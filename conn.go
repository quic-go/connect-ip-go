package connectip

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/quic-go/connect-ip-go/qlog"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/qlogwriter"
	"github.com/quic-go/quic-go/quicvarint"
)

type CloseError struct {
	Remote bool
	err    error
}

func (e *CloseError) Error() string {
	if e.err == nil {
		return net.ErrClosed.Error()
	}
	return e.err.Error()
}

func (e *CloseError) Is(target error) bool { return target == net.ErrClosed }

// Unwrap returns the error that ended the stream, or nil after a FIN, Close, or H3_NO_ERROR.
func (e *CloseError) Unwrap() error { return e.err }

// closeCause returns nil if the stream or the connection was closed with H3_NO_ERROR.
func closeCause(err error) error {
	h3Err, ok := errors.AsType[*http3.Error](err)
	if ok && h3Err.ErrorCode == http3.ErrCodeNoError {
		return nil
	}
	return err
}

type http3Stream interface {
	io.ReadWriteCloser
	ReceiveDatagram(context.Context) ([]byte, error)
	SendDatagram([]byte) error
	TryWriteAll([]byte) error
	CancelRead(quic.StreamErrorCode)
	CancelWrite(quic.StreamErrorCode)
	SetWriteDeadline(time.Time) error
	StreamID() quic.StreamID
	QlogTrace() qlogwriter.Trace
}

var (
	_ http3Stream = &http3.Stream{}
	_ http3Stream = &http3.RequestStream{}
)

// If a packet is too large to fit into a QUIC datagram,
// we send an ICMP Packet Too Big packet.
// On IPv6, the minimum MTU of a link is 1280 bytes.
const minMTU = 1280

// Bound pending capsules in both directions. Queues only grow when the peer
// falls behind reading the stream or the application falls behind receiving updates.
const maxQueuedCapsules = 128

// closeTimeout bounds how long we wait for the peer to close the stream
// before closing the QUIC connection.
const closeTimeout = time.Second

type streamWrite struct {
	Data []byte
	Fin  bool
}

// Conn is a connection that proxies IP packets over HTTP/3.
type Conn struct {
	str         http3Stream
	closeConn   func() error
	writeNotify chan struct{}
	writeDone   chan error
	readDone    chan struct{}

	assignedAddressUpdates  chan []AssignedAddress
	addressRequests         chan *addressRequestCapsule
	availableRouteUpdates   chan []IPRoute
	dnsConfigurationUpdates chan []DNSConfiguration
	pref64Updates           chan []netip.Prefix

	mu                   sync.Mutex
	queuedWrites         []streamWrite
	peerAddresses        []netip.Prefix // IP prefixes that we assigned to the peer
	localRoutes          []IPRoute      // IP routes that we advertised to the peer
	assignedAddresses    []netip.Prefix // IP prefixes that the peer assigned to us
	peerRoutes           []IPRoute      // IP routes that the peer advertised to us
	lastAddressRequestID AddressRequestID

	ctx       context.Context // canceled when the connection is closed, with a *CloseError as the cause
	ctxCancel context.CancelCauseFunc

	qlogger          qlogwriter.Recorder
	qloggerMx        sync.Mutex
	qloggerProducers int // the open connection, and calls that may produce qlog events
}

func newProxiedConn(str http3Stream, closeConn func() error) *Conn {
	var qlogger qlogwriter.Recorder
	if qlogTrace := str.QlogTrace(); qlogTrace != nil {
		qlogger = qlogTrace.AddProducer()
	}
	ctx, ctxCancel := context.WithCancelCause(context.Background())
	c := &Conn{
		str:                     str,
		closeConn:               closeConn,
		qlogger:                 qlogger,
		writeNotify:             make(chan struct{}, 1),
		writeDone:               make(chan error, 1),
		readDone:                make(chan struct{}),
		assignedAddressUpdates:  make(chan []AssignedAddress, maxQueuedCapsules),
		addressRequests:         make(chan *addressRequestCapsule, maxQueuedCapsules),
		availableRouteUpdates:   make(chan []IPRoute, 1),
		dnsConfigurationUpdates: make(chan []DNSConfiguration, 1),
		pref64Updates:           make(chan []netip.Prefix, 1),
		ctx:                     ctx,
		ctxCancel:               ctxCancel,
	}
	if qlogger != nil {
		c.qloggerProducers = 1
	}
	go func() {
		// A close with H3_NO_ERROR is handled like a FIN.
		err := closeCause(c.readFromStream())
		c.mu.Lock()
		if c.ctx.Err() == nil {
			c.ctxCancel(&CloseError{Remote: true, err: err})
			if err != nil {
				// Abort without consuming the remaining capsule payload.
				c.str.CancelRead(quic.StreamErrorCode(http3.ErrCodeExcessiveLoad))
				c.str.CancelWrite(quic.StreamErrorCode(http3.ErrCodeExcessiveLoad))
				close(c.writeNotify)
			} else {
				_ = c.queueWrite(streamWrite{Fin: true})
			}
		}
		c.mu.Unlock()
		close(c.readDone)
		// Capsules are only created while the connection is open, and parsed by this goroutine.
		// Since the connection is closed now, no more capsules can be logged.
		if c.qlogger != nil {
			c.removeQlogProducer()
		}
	}()
	go func() {
		err := c.writeToStream()
		if err != nil {
			c.mu.Lock()
			if c.ctx.Err() == nil {
				c.ctxCancel(&CloseError{Remote: true, err: err})
				c.str.CancelRead(quic.StreamErrorCode(http3.ErrCodeExcessiveLoad))
				c.str.CancelWrite(quic.StreamErrorCode(http3.ErrCodeExcessiveLoad))
			} else {
				// A capsule couldn't be queued during graceful shutdown.
				c.str.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
			}
			c.mu.Unlock()
		}
		c.writeDone <- err
		close(c.writeDone)
	}()
	return c
}

// AdvertiseRoute schedules an advertisement of the available routes to the peer.
// It returns once the advertisement has been queued.
func (c *Conn) AdvertiseRoute(routes []IPRoute) error {
	if len(routes) > maxRoutesPerCapsule {
		return fmt.Errorf("connect-ip: route advertisement contains too many routes: %d (maximum %d)", len(routes), maxRoutesPerCapsule)
	}
	if err := validateRouteAdvertisement(routes); err != nil {
		return err
	}

	c.mu.Lock()
	if err := context.Cause(c.ctx); err != nil {
		c.mu.Unlock()
		return err
	}
	routes = slices.Clone(routes)
	err := c.queueCapsule(&routeAdvertisementCapsule{IPAddressRanges: routes})
	if err == nil {
		c.localRoutes = routes
	}
	c.mu.Unlock()
	if err != nil {
		_ = c.Close()
		return err
	}
	return nil
}

// RequestAddresses requests address prefixes from the peer and returns once the
// request is queued. It allocates a unique, nonzero ID for each prefix in input order.
// The IDs have no semantic meaning and can be used to correlate assignments
// returned by [Conn.ReceiveAddressAssignment] with the requested prefixes.
//
// Prefixes must be valid, with all bits outside the prefix set to zero.
// An unspecified address (0.0.0.0 or ::) requests any address of that family,
// with the prefix length indicating the preferred size.
func (c *Conn) RequestAddresses(prefixes []netip.Prefix) ([]AddressRequestID, error) {
	if len(prefixes) > maxAddressesPerCapsule {
		return nil, fmt.Errorf("connect-ip: address request contains too many prefixes: %d (maximum %d)", len(prefixes), maxAddressesPerCapsule)
	}
	if len(prefixes) == 0 {
		return nil, errors.New("connect-ip: address request must contain at least one prefix")
	}
	for i, p := range prefixes {
		if !p.IsValid() || p != p.Masked() {
			return nil, fmt.Errorf("connect-ip: invalid requested prefix %d: %s", i, p)
		}
	}

	c.mu.Lock()
	if err := context.Cause(c.ctx); err != nil {
		c.mu.Unlock()
		return nil, err
	}
	ids := make([]AddressRequestID, len(prefixes))
	for i := range ids {
		ids[i] = c.lastAddressRequestID + AddressRequestID(i) + 1
	}
	capsule := &addressRequestCapsule{RequestIDs: ids, Prefixes: prefixes}
	err := c.queueCapsule(capsule)
	if err == nil {
		c.lastAddressRequestID = ids[len(ids)-1]
	}
	c.mu.Unlock()
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	return ids, nil
}

// ReceiveAddressAssignment waits for the next complete address assignment,
// Each assignment replaces the preceding one; request IDs only provide optional correlation.
// Call this method in a loop from one goroutine.
func (c *Conn) ReceiveAddressAssignment(ctx context.Context) ([]AssignedAddress, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case assignment := <-c.assignedAddressUpdates:
		return assignment, nil
	case <-c.ctx.Done():
		// Deliver queued responses before reporting closure.
		select {
		case assignment := <-c.assignedAddressUpdates:
			return assignment, nil
		default:
			return nil, context.Cause(c.ctx)
		}
	}
}

// ReceiveAddressRequest waits for the next address request from the peer.
// This method should be called in a loop, and each request should be answered with [AddressRequest.Respond].
func (c *Conn) ReceiveAddressRequest(ctx context.Context) (*AddressRequest, error) {
	var requested *addressRequestCapsule
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case requested = <-c.addressRequests:
	case <-c.ctx.Done():
		select {
		case requested = <-c.addressRequests:
		default:
			return nil, context.Cause(c.ctx)
		}
	}
	return newAddressRequest(c, requested), nil
}

// AssignAddresses schedules an assignment of address prefixes to the peer.
// A nil or empty slice removes all assigned addresses.
func (c *Conn) AssignAddresses(prefixes []netip.Prefix) error {
	capsule := &addressAssignCapsule{
		AssignedAddresses: make([]AssignedAddress, len(prefixes)),
	}
	for i, p := range prefixes {
		capsule.AssignedAddresses[i] = AssignedAddress{IPPrefix: p}
	}
	return c.sendAddressAssignment(capsule)
}

func (c *Conn) sendAddressAssignment(capsule *addressAssignCapsule) error {
	if len(capsule.AssignedAddresses) > maxAddressesPerCapsule {
		return fmt.Errorf("connect-ip: address assignment contains too many addresses: %d (maximum %d)", len(capsule.AssignedAddresses), maxAddressesPerCapsule)
	}
	for i, addr := range capsule.AssignedAddresses {
		p := addr.IPPrefix
		if !p.IsValid() || p != p.Masked() {
			return fmt.Errorf("connect-ip: invalid assigned prefix %d: %s", i, p)
		}
	}

	c.mu.Lock()
	if err := context.Cause(c.ctx); err != nil {
		c.mu.Unlock()
		return err
	}
	if err := c.queueCapsule(capsule); err != nil {
		c.mu.Unlock()
		_ = c.Close()
		return err
	}

	// Keep an empty assignment distinct from not having sent one.
	prefixes := make([]netip.Prefix, 0, len(capsule.AssignedAddresses))
	for _, assigned := range capsule.AssignedAddresses {
		if !assigned.Rejected() {
			prefixes = append(prefixes, assigned.IPPrefix)
		}
	}
	c.peerAddresses = prefixes
	c.mu.Unlock()
	return nil
}

// SendDNSConfiguration schedules a DNS configuration update to the peer.
// The update supersedes the DNS configuration previously sent on this connection.
//
// To avoid leaking DNS traffic outside the tunnel, the application is responsible
// for advertising the corresponding routes before calling this method. See
// [Section 5 of draft-ietf-masque-connect-ip-dns-06].
//
// [Section 5 of draft-ietf-masque-connect-ip-dns-06]: https://datatracker.ietf.org/doc/html/draft-ietf-masque-connect-ip-dns-06#section-5
func (c *Conn) SendDNSConfiguration(configurations []DNSConfiguration) error {
	for _, config := range configurations {
		if err := config.validate(); err != nil {
			return fmt.Errorf("invalid DNS configuration: %w", err)
		}
	}
	capsule := &dnsAssignCapsule{DNSConfigurations: configurations}
	if size := len(capsule.payload()); size > maxDNSAssignCapsuleSize {
		return fmt.Errorf("connect-ip: DNS_ASSIGN capsule too large: %d bytes (maximum %d)", size, maxDNSAssignCapsuleSize)
	}
	return c.sendCapsule(capsule)
}

// ReceiveDNSConfiguration waits for the next DNS configuration update from the peer.
// Each update supersedes the preceding one.
func (c *Conn) ReceiveDNSConfiguration(ctx context.Context) ([]DNSConfiguration, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.ctx.Done():
		return nil, context.Cause(c.ctx)
	case configurations := <-c.dnsConfigurationUpdates:
		return configurations, nil
	}
}

// SendPREF64Configuration schedules an update of the NAT64 prefixes to use for
// IPv6/IPv4 address synthesis. It returns once the update has been queued. An
// empty slice clears the previously sent configuration.
func (c *Conn) SendPREF64Configuration(prefixes []netip.Prefix) error {
	if len(prefixes) > maxPREF64Prefixes {
		return fmt.Errorf("connect-ip: PREF64 capsule contains too many prefixes: %d (maximum %d)", len(prefixes), maxPREF64Prefixes)
	}
	for i, prefix := range prefixes {
		if !prefix.IsValid() || !prefix.Addr().Is6() || prefix.Addr().Is4In6() {
			return fmt.Errorf("invalid NAT64 prefix %d: not an IPv6 prefix", i)
		}
		switch prefix.Bits() {
		case 32, 40, 48, 56, 64, 96:
		default:
			return fmt.Errorf("invalid NAT64 prefix %d: invalid prefix length %d", i, prefix.Bits())
		}
		if prefix != prefix.Masked() {
			return fmt.Errorf("invalid NAT64 prefix %d: not a masked prefix", i)
		}
	}
	return c.sendCapsule(&pref64Capsule{Prefixes: prefixes})
}

// ReceivePREF64Configuration waits for the next NAT64 prefix update from the
// peer. An empty slice means that NAT64 prefixes are not available.
func (c *Conn) ReceivePREF64Configuration(ctx context.Context) ([]netip.Prefix, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.ctx.Done():
		return nil, context.Cause(c.ctx)
	case prefixes := <-c.pref64Updates:
		return prefixes, nil
	}
}

func (c *Conn) sendCapsule(capsule capsule) error {
	c.mu.Lock()
	if err := context.Cause(c.ctx); err != nil {
		c.mu.Unlock()
		return err
	}
	err := c.queueCapsule(capsule)
	c.mu.Unlock()
	if err != nil {
		_ = c.Close()
		return err
	}
	return nil
}

// queueCapsule serializes and queues a capsule, and logs it to qlog.
// The capsule is logged when it is queued, since this is when local state changes take effect.
func (c *Conn) queueCapsule(capsule capsule) error {
	data := capsule.append(nil)
	if err := c.queueWrite(streamWrite{Data: data}); err != nil {
		return err
	}
	if c.qlogger != nil {
		_, typeLen, _ := quicvarint.Parse(data)
		pl, _, _ := quicvarint.Parse(data[typeLen:])
		c.qlogger.RecordEvent(qlog.CapsuleCreated{
			StreamID: c.str.StreamID(),
			Capsule:  toQlogCapsule(capsule, qlog.RawInfo{Length: len(data), PayloadLength: int(pl)}),
		})
	}
	return nil
}

func (c *Conn) queueWrite(w streamWrite) error {
	if w.Fin {
		// Interrupt pending capsule writes so shutdown cannot stall.
		_ = c.str.SetWriteDeadline(time.Now())
	} else if len(c.queuedWrites) >= maxQueuedCapsules {
		err := errors.New("connect-ip: capsule queue full")
		c.ctxCancel(&CloseError{Remote: false, err: err})
		c.str.CancelRead(quic.StreamErrorCode(http3.ErrCodeExcessiveLoad))
		c.str.CancelWrite(quic.StreamErrorCode(http3.ErrCodeExcessiveLoad))
		close(c.writeNotify)
		return err
	}

	c.queuedWrites = append(c.queuedWrites, w)

	select {
	case c.writeNotify <- struct{}{}:
	default:
	}
	return nil
}

func queueLatest[T any](ch chan T, value T) {
	for {
		select {
		case ch <- value:
			return
		case <-ch:
		}
	}
}

// Routes returns the routes that the peer currently advertised.
// Note that at any point during the connection, the peer can change the advertised routes.
// It is therefore recommended to call this function in a loop.
func (c *Conn) Routes(ctx context.Context) ([]IPRoute, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.ctx.Done():
		return nil, context.Cause(c.ctx)
	case routes := <-c.availableRouteUpdates:
		return routes, nil
	}
}

func (c *Conn) readFromStream() error {
	r := &countingByteReader{Reader: quicvarint.NewReader(c.str)}
	p := http3.NewCapsuleParser(r)
	for {
		r.Reset()
		t, cr, err := p.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		payloadLen := cr.Remaining()
		capsule, err := parseCapsule(t, cr)
		if err != nil {
			return err
		}
		if c.qlogger != nil {
			raw := qlog.RawInfo{Length: r.NumRead, PayloadLength: int(payloadLen)}
			qlogCapsule := qlog.Capsule{Capsule: qlog.UnknownCapsule{Type: uint64(t), Raw: raw}}
			if capsule != nil {
				qlogCapsule = toQlogCapsule(capsule, raw)
			}
			c.qlogger.RecordEvent(qlog.CapsuleParsed{StreamID: c.str.StreamID(), Capsule: qlogCapsule})
		}
		switch capsule := capsule.(type) {
		case *addressAssignCapsule:
			prefixes := make([]netip.Prefix, 0, len(capsule.AssignedAddresses))
			for _, assigned := range capsule.AssignedAddresses {
				if !assigned.Rejected() {
					prefixes = append(prefixes, assigned.IPPrefix)
				}
			}
			c.mu.Lock()
			c.assignedAddresses = prefixes
			c.mu.Unlock()
			select {
			case c.assignedAddressUpdates <- capsule.AssignedAddresses:
			default:
				return errors.New("connect-ip: address assignment queue full")
			}
		case *addressRequestCapsule:
			select {
			case c.addressRequests <- capsule:
			default:
				return errors.New("connect-ip: address request queue full")
			}
		case *routeAdvertisementCapsule:
			// Store the routes first, so that WritePacket can send to them once Routes returns them.
			c.mu.Lock()
			c.peerRoutes = slices.Clone(capsule.IPAddressRanges)
			c.mu.Unlock()
			queueLatest(c.availableRouteUpdates, capsule.IPAddressRanges)
		case *dnsAssignCapsule:
			queueLatest(c.dnsConfigurationUpdates, capsule.DNSConfigurations)
		case *pref64Capsule:
			queueLatest(c.pref64Updates, capsule.Prefixes)
		}
	}
}

func (c *Conn) writeToStream() error {
	for range c.writeNotify {
		for {
			c.mu.Lock()
			if len(c.queuedWrites) == 0 {
				c.mu.Unlock()
				break
			}
			w := c.queuedWrites[0]
			c.queuedWrites[0] = streamWrite{}
			c.queuedWrites = c.queuedWrites[1:]
			c.mu.Unlock()

			if w.Fin {
				// Close fails if the peer stopped reading. The FIN doesn't matter then.
				_ = c.str.Close()
				return nil
			}
			n, err := c.str.Write(w.Data)
			if err != nil && c.ctx.Err() != nil {
				// Closing interrupts blocked writes. Queue the rest without blocking.
				err = c.str.TryWriteAll(w.Data[n:])
			}
			if err != nil {
				// Don't abort if the peer stopped reading with H3_NO_ERROR.
				return closeCause(err)
			}
		}
	}
	return context.Cause(c.ctx)
}

func (c *Conn) recordForwardedPacket(source qlog.Endpoint, packet qlog.Packet) {
	if c.qlogger == nil {
		return
	}
	c.qlogger.RecordEvent(qlog.PacketProcessed{
		StreamID: c.str.StreamID(),
		Source:   source,
		Packet:   packet,
		Outcome:  qlog.PacketForwarded,
	})
}

func (c *Conn) recordDroppedPacket(src qlog.Endpoint, p qlog.Packet, reason qlog.PacketDropReason, icmpResp *qlog.Packet) {
	if c.qlogger == nil {
		return
	}
	ev := qlog.PacketProcessed{
		StreamID: c.str.StreamID(),
		Source:   src,
		Packet:   p,
		Outcome:  qlog.PacketDropped,
		Reason:   reason,
	}
	if icmpResp != nil {
		ev.ICMPResponse = &qlog.ICMPResponse{To: src, Packet: *icmpResp}
	}
	c.qlogger.RecordEvent(ev)
}

// addQlogProducer registers a call that may produce qlog events.
// It only fails after the connection was closed, so callers must check for closure after calling it.
func (c *Conn) addQlogProducer() bool {
	c.qloggerMx.Lock()
	defer c.qloggerMx.Unlock()

	if c.qloggerProducers == 0 {
		return false
	}
	c.qloggerProducers++
	return true
}

// removeQlogProducer closes the qlogger when the last producer is removed.
func (c *Conn) removeQlogProducer() {
	c.qloggerMx.Lock()
	defer c.qloggerMx.Unlock()

	c.qloggerProducers--
	if c.qloggerProducers == 0 {
		c.qlogger.Close()
	}
}

// closeError converts the error of a datagram operation into a *CloseError.
// Datagram operations can fail before readFromStream closes the connection.
func (c *Conn) closeError(err error) error {
	if cause := context.Cause(c.ctx); cause != nil {
		return cause
	}
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return &CloseError{Remote: true, err: closeCause(err)}
}

func (c *Conn) ReadPacket(b []byte) (n int, err error) {
	if c.qlogger != nil && c.addQlogProducer() {
		defer c.removeQlogProducer()
	}
start:
	data, err := c.str.ReceiveDatagram(c.ctx)
	if err != nil {
		return 0, c.closeError(err)
	}
	contextID, n, err := quicvarint.Parse(data)
	if err != nil {
		// TODO: close connection
		return 0, fmt.Errorf("connect-ip: malformed datagram: %w", err)
	}
	if contextID != 0 {
		// Drop this datagram. We currently only support proxying of IP payloads.
		goto start
	}
	if err := c.handleIncomingProxiedPacket(data[n:]); err != nil {
		log.Printf("dropping proxied packet: %s", err)
		goto start
	}
	return copy(b, data[n:]), nil
}

func (c *Conn) handleIncomingProxiedPacket(data []byte) error {
	src, dst, ipProto, err := parseIPHeader(data)
	if err != nil {
		c.recordDroppedPacket(
			qlog.EndpointPeer,
			qlog.Packet{Header: toQlogHeader(data), Raw: qlog.RawInfo{Length: len(data), PayloadLength: qlog.OmitLength}},
			qlog.PacketDropInvalid,
			nil,
		)
		return err
	}
	var qlogPacket qlog.Packet
	if c.qlogger != nil {
		qlogPacket = toQlogPacket(data, ipProto)
	}

	c.mu.Lock()
	assignedAddresses := c.assignedAddresses
	localRoutes := c.localRoutes
	peerAddresses := c.peerAddresses
	peerRoutes := c.peerRoutes
	c.mu.Unlock()

	// We don't necessarily assign any addresses to the peer.
	// For example, in the Remote Access VPN use case (RFC 9484, section 8.1),
	// the client accepts incoming traffic from all IPs.
	if !isAllowedSource(src, peerAddresses, nil) {
		// ICMP errors can originate from any router on the path (see Section 7.2.1 of RFC 9484).
		// We accept them if we could have sent the packet that caused the error.
		invoking, ok := icmpInvokingPacket(data, ipProto)
		if !ok {
			// TODO: send ICMP
			c.recordDroppedPacket(qlog.EndpointPeer, qlogPacket, qlog.PacketDropSourceAddressNotAllowed, nil)
			return fmt.Errorf("connect-ip: datagram source address not allowed: %s", src)
		}
		invokingSrc, invokingDst, invokingProto, err := parseTruncatedIPHeader(invoking)
		if err != nil {
			c.recordDroppedPacket(qlog.EndpointPeer, qlogPacket, qlog.PacketDropInvalid, nil)
			return errors.New("connect-ip: malformed ICMP error message")
		}
		// ICMP errors are always sent to the source address of the packet that caused the error.
		if invokingSrc != dst {
			c.recordDroppedPacket(qlog.EndpointPeer, qlogPacket, qlog.PacketDropSourceAddressNotAllowed, nil)
			return fmt.Errorf("connect-ip: ICMP error sent to %s for a packet from %s", dst, invokingSrc)
		}
		if !isAllowedSource(invokingSrc, assignedAddresses, localRoutes) ||
			!isAllowedDestination(invokingDst, invokingProto, peerAddresses, peerRoutes) {
			c.recordDroppedPacket(qlog.EndpointPeer, qlogPacket, qlog.PacketDropSourceAddressNotAllowed, nil)
			return fmt.Errorf(
				"connect-ip: ICMP error for a packet that couldn't have been sent through the tunnel: %s -> %s (protocol: %d)",
				invokingSrc, invokingDst, invokingProto,
			)
		}
	}

	// The destination IP address is valid if it
	// 1. is within one of the ranges assigned to us, or
	// 2. is within one of the ranges that we advertised to the peer.
	if reason, ok := checkDestination(dst, ipProto, assignedAddresses, localRoutes); !ok {
		// TODO: send ICMP
		c.recordDroppedPacket(qlog.EndpointPeer, qlogPacket, reason, nil)
		return fmt.Errorf("connect-ip: datagram destination address / protocol not allowed: %s (protocol: %d)", dst, ipProto)
	}
	c.recordForwardedPacket(qlog.EndpointPeer, qlogPacket)
	return nil
}

// WritePacket writes an IP packet to the stream.
// The packet is dropped unless its destination was assigned to the peer or matches one of the peer's routes.
// If the peer assigned addresses to us, the source address needs to be one of these addresses,
// or be covered by one of the routes that we advertised.
// If sending the packet fails, it might return an ICMP packet.
// It is the caller's responsibility to send the ICMP packet to the sender.
func (c *Conn) WritePacket(b []byte) (icmp []byte, err error) {
	if c.qlogger != nil && c.addQlogProducer() {
		defer c.removeQlogProducer()
	}
	// The stream's send side is closed asynchronously,
	// so it might still accept datagrams after the connection was closed.
	select {
	case <-c.ctx.Done():
		return nil, context.Cause(c.ctx)
	default:
	}

	data, qlogPacket, err := c.composeDatagram(b)
	if err != nil {
		log.Printf("dropping proxied packet (%d bytes) that can't be proxied: %s", len(b), err)
		return nil, nil
	}
	if err := c.str.SendDatagram(data); err != nil {
		if _, ok := errors.AsType[*quic.DatagramTooLargeError](err); ok {
			resp := newICMPTooLargePacket(b, minMTU)
			icmpPacket, err := resp.Marshal()
			if err != nil {
				log.Printf("failed to compose ICMP too large packet: %s", err)
				c.recordDroppedPacket(qlog.EndpointApplication, qlogPacket, qlog.PacketDropTooLarge, nil)
				return nil, nil
			}
			c.recordDroppedPacket(qlog.EndpointApplication, qlogPacket, qlog.PacketDropTooLarge, new(toQlogICMPPacket(resp, len(icmpPacket))))
			return icmpPacket, nil
		}
		c.recordDroppedPacket(qlog.EndpointApplication, qlogPacket, qlog.PacketDropSendError, nil)
		return nil, c.closeError(err)
	}
	c.recordForwardedPacket(qlog.EndpointApplication, qlogPacket)
	return nil, nil
}

func (c *Conn) composeDatagram(b []byte) ([]byte, qlog.Packet, error) {
	src, dst, ipProto, err := parseIPHeader(b)
	if err != nil {
		c.recordDroppedPacket(
			qlog.EndpointApplication,
			qlog.Packet{Header: toQlogHeader(b), Raw: qlog.RawInfo{Length: len(b), PayloadLength: qlog.OmitLength}},
			qlog.PacketDropInvalid,
			nil,
		)
		return nil, qlog.Packet{}, err
	}
	var qlogPacket qlog.Packet
	if c.qlogger != nil {
		qlogPacket = toQlogPacket(b, ipProto)
	}

	c.mu.Lock()
	assignedAddresses := c.assignedAddresses
	localRoutes := c.localRoutes
	peerAddresses := c.peerAddresses
	peerRoutes := c.peerRoutes
	c.mu.Unlock()

	// The source IP address is valid if
	// 1. the peer didn't assign any addresses to us, or
	// 2. it is within one of the ranges assigned to us, or
	// 3. it is within one of the ranges that we advertised to the peer (independent of the IP protocol),
	//    since we're forwarding packets from these networks.
	//
	// ICMP errors can originate from any router on the path, so we don't check their source address.
	// Instead, we check that we would have accepted the packet that caused the error from the peer.
	// This prevents proxies from forwarding ICMP errors to the wrong client
	// when clients share an address (see Section 11 of RFC 9484).
	if invoking, ok := icmpInvokingPacket(b, ipProto); ok {
		invokingSrc, invokingDst, invokingProto, err := parseTruncatedIPHeader(invoking)
		if err != nil {
			c.recordDroppedPacket(qlog.EndpointApplication, qlogPacket, qlog.PacketDropInvalid, nil)
			return nil, qlog.Packet{}, errors.New("connect-ip: malformed ICMP error message")
		}
		// ICMP errors are always sent to the source address of the packet that caused the error.
		if invokingSrc != dst {
			c.recordDroppedPacket(qlog.EndpointApplication, qlogPacket, qlog.PacketDropDestinationAddressNotAllowed, nil)
			return nil, qlog.Packet{}, fmt.Errorf("connect-ip: ICMP error sent to %s for a packet from %s", dst, invokingSrc)
		}
		if !isAllowedSource(invokingSrc, peerAddresses, nil) ||
			!isAllowedDestination(invokingDst, invokingProto, assignedAddresses, localRoutes) {
			c.recordDroppedPacket(qlog.EndpointApplication, qlogPacket, qlog.PacketDropDestinationAddressNotAllowed, nil)
			return nil, qlog.Packet{}, fmt.Errorf(
				"connect-ip: ICMP error for a packet that couldn't have been received through the tunnel: %s -> %s (protocol: %d)",
				invokingSrc, invokingDst, invokingProto,
			)
		}
	} else if !isAllowedSource(src, assignedAddresses, localRoutes) {
		c.recordDroppedPacket(qlog.EndpointApplication, qlogPacket, qlog.PacketDropSourceAddressNotAllowed, nil)
		return nil, qlog.Packet{}, fmt.Errorf("connect-ip: source address not allowed: %s", src)
	}
	// The destination IP address is valid if it
	// 1. is within one of the ranges that we assigned to the peer, or
	// 2. is within one of the ranges that the peer advertised to us.
	if reason, ok := checkDestination(dst, ipProto, peerAddresses, peerRoutes); !ok {
		c.recordDroppedPacket(qlog.EndpointApplication, qlogPacket, reason, nil)
		return nil, qlog.Packet{}, fmt.Errorf("connect-ip: destination address / protocol not allowed: %s (protocol: %d)", dst, ipProto)
	}

	switch ipVersion(b) {
	case 4:
		ttl := b[8]
		if ttl <= 1 {
			c.recordDroppedPacket(qlog.EndpointApplication, qlogPacket, qlog.PacketDropHopLimitExceeded, nil)
			return nil, qlog.Packet{}, fmt.Errorf("connect-ip: datagram TTL too small: %d", ttl)
		}
		b[8]-- // decrement TTL
		// recalculate the checksum
		hdrLen := int(b[0]&0x0f) * 4
		binary.BigEndian.PutUint16(b[10:12], calculateIPv4Checksum(b[:hdrLen]))
	case 6:
		hopLimit := b[7]
		if hopLimit <= 1 {
			c.recordDroppedPacket(qlog.EndpointApplication, qlogPacket, qlog.PacketDropHopLimitExceeded, nil)
			return nil, qlog.Packet{}, fmt.Errorf("connect-ip: datagram Hop Limit too small: %d", hopLimit)
		}
		b[7]-- // Decrement Hop Limit
	}
	data := make([]byte, 0, len(contextIDZero)+len(b))
	data = append(data, contextIDZero...)
	data = append(data, b...)
	return data, qlogPacket, nil
}

func (c *Conn) Close() error {
	c.mu.Lock()
	if c.ctx.Err() == nil {
		c.ctxCancel(&CloseError{Remote: false})
		_ = c.queueWrite(streamWrite{Fin: true})
	}
	c.mu.Unlock()
	err := <-c.writeDone
	if c.closeConn == nil {
		c.str.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
		return err
	}
	// The peer closes the stream once it has read all capsules.
	// Closing the QUIC connection earlier would discard capsules that weren't delivered yet.
	go func() {
		select {
		case <-c.readDone:
		case <-time.After(closeTimeout):
		}
		_ = c.closeConn()
	}()
	return err
}
