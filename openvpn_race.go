package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xhwarp/warp-client/internal/core"
)

const (
	// openvpnRaceBatchSize is how many VPN Gate relays race concurrently over
	// ONE shared WARP underlay inside a single temporary mihomo core.
	// 4 keeps the WARP underlay uncongested while cutting worst-case dead-relay
	// waiting by ~4x and comparing real throughput across live peers.
	openvpnRaceBatchSize = 4
	// openvpnMaxRaceBatches bounds how many concurrent batches one connect pass
	// runs on a confirmed underlay (3 × 4 = up to 12 relays).
	openvpnMaxRaceBatches = 3
	// openvpnRepairMaxRaceBatches bounds live health-repair batches (2 × 4 = 8 relays).
	openvpnRepairMaxRaceBatches = 2
	// openvpnRaceGraceWindow is the short comparison window after the first
	// qualifying fast relay finishes: live peers already mid-handshake (or
	// queued for their solo speed test) get 4s to report true solo speed so
	// the fastest one wins without waiting the full handshake timeout for dead
	// relays.
	openvpnRaceGraceWindow = 4 * time.Second
	// openvpnRaceSlowGraceWindow bounds how long we keep waiting for a fast
	// peer after a slow-but-working relay (< openvpnMinBps) succeeds.
	openvpnRaceSlowGraceWindow = 9 * time.Second
	// openvpnRacePinGraceWindow bounds how long we wait for an explicitly
	// pinned relay after a fallback peer has already succeeded.
	openvpnRacePinGraceWindow = 10 * time.Second
	// openvpnRaceSpeedBytes / Timeout measure real solo throughput (serialized
	// via a 1-slot semaphore so siblings do not split the shared WARP pipe).
	// On a 256 KiB cold-TCP download over a 200-500ms double tunnel (and ISPs
	// that shape cross-border UDP/TCP to ~1 Mbps / ~120 KB/s), healthy relays
	// measure 75-200 KB/s, while stalled/throttled relays sit under 50 KB/s.
	openvpnRaceSpeedBytes      = 256 * 1024
	openvpnRaceSpeedTimeout    = 6 * time.Second
	openvpnRacePartialMinBytes = 16 * 1024
	openvpnRaceFastBps         = 75 * 1024
	// openvpnBaseProbeTimeoutWG / MASQUE bound the independent WARP underlay
	// liveness check that warms up and verifies the WARP base before launching
	// the concurrent OpenVPN workers.
	openvpnBaseProbeTimeoutWG     = 9 * time.Second
	openvpnBaseProbeTimeoutMASQUE = 12 * time.Second
	openvpnBaseProbeReqTimeout    = 5 * time.Second
)

func openvpnBaseProbeTimeoutFor(run protoRun) time.Duration {
	if run.isMASQUE() {
		return openvpnBaseProbeTimeoutMASQUE
	}
	return openvpnBaseProbeTimeoutWG
}

// pickFreePorts binds n distinct ephemeral loopback TCP ports simultaneously
// before releasing them, avoiding accidental port collisions inside one config.
func pickFreePorts(n int) ([]int, error) {
	if n <= 0 {
		return nil, nil
	}
	lns := make([]net.Listener, 0, n)
	ports := make([]int, 0, n)
	closeAll := func() {
		for _, ln := range lns {
			_ = ln.Close()
		}
	}
	for i := 0; i < n; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			closeAll()
			return nil, fmt.Errorf("分配本地探测端口失败: %w", err)
		}
		lns = append(lns, ln)
		ports = append(ports, ln.Addr().(*net.TCPAddr).Port)
	}
	closeAll()
	return ports, nil
}

// splitOpenVPNBatches groups relays into race batches of at most batchSize.
// When region is non-empty, in-country relays are never mixed with abroad
// fallbacks inside the same batch so an abroad peer can never cut off or
// outrank the country the user asked for.
func splitOpenVPNBatches(relays []vpnGateNode, region string, batchSize int) [][]vpnGateNode {
	if batchSize <= 0 {
		batchSize = openvpnRaceBatchSize
	}
	region = strings.ToUpper(strings.TrimSpace(region))
	seen := make(map[string]bool, len(relays))
	var valid []vpnGateNode
	for _, n := range relays {
		id := n.id()
		if id == "" || seen[id] || n.Profile == "" {
			continue
		}
		if _, err := parseOVPNProfile(n.Profile); err != nil {
			continue
		}
		seen[id] = true
		valid = append(valid, n)
	}
	if len(valid) == 0 {
		return nil
	}
	var batches [][]vpnGateNode
	chunk := func(pool []vpnGateNode) {
		for start := 0; start < len(pool); start += batchSize {
			end := start + batchSize
			if end > len(pool) {
				end = len(pool)
			}
			batches = append(batches, append([]vpnGateNode(nil), pool[start:end]...))
		}
	}
	if region == "" {
		chunk(valid)
		return batches
	}
	var inCountry, abroad []vpnGateNode
	for _, n := range valid {
		if strings.EqualFold(n.CountryShort, region) {
			inCountry = append(inCountry, n)
		} else {
			abroad = append(abroad, n)
		}
	}
	chunk(inCountry)
	chunk(abroad)
	return batches
}

// renderOpenVPNRaceConfig builds a headless single-core mihomo config that
// mounts one WARP underlay and N OpenVPN candidate relays simultaneously, each
// bound to its own loopback mixed listener so workers can race handshakes and
// throughput probes concurrently while another goroutine verifies the WARP base.
func renderOpenVPNRaceConfig(opts options, ce cachedEndpoint, run protoRun, batch []vpnGateNode, apiPort, mixedPort, basePort int, relayPorts []int) ([]byte, error) {
	if len(batch) == 0 {
		return nil, fmt.Errorf("OpenVPN 竞速批次为空")
	}
	if len(relayPorts) != len(batch) {
		return nil, fmt.Errorf("OpenVPN 竞速端口数不匹配（%d != %d）", len(relayPorts), len(batch))
	}
	if outer != nil {
		return nil, fmt.Errorf("OpenVPN 出口不支持嵌套协议")
	}
	endpoint := ce.Endpoint
	if _, _, err := net.SplitHostPort(endpoint); err != nil {
		endpoint = net.JoinHostPort(endpoint, strconv.Itoa(primaryWarpPorts[0]))
	}

	renderOpts := opts
	renderOpts.confType = confTypeMihomo
	renderOpts.tunMode = false
	renderOpts.family = famV4
	renderOpts.ipv6 = false

	baseName := mihomoName(run)
	baseProxy, err := mihomoProxy(renderOpts, baseName, endpoint, run, opts.mtu, []string{"1.1.1.1", "1.0.0.1"})
	if err != nil {
		return nil, err
	}

	proxies := make([][]kv, 0, 1+len(batch))
	proxies = append(proxies, baseProxy)
	relayNames := make([]string, 0, len(batch))
	hsTimeout := openvpnHandshakeTimeoutFor(run)
	capMTU := nestedMTU(opts.mtu)
	for i, n := range batch {
		prof, perr := parseOVPNProfile(n.Profile)
		if perr != nil {
			return nil, fmt.Errorf("OpenVPN 节点 %s 配置无效: %w", n.id(), perr)
		}
		name := fmt.Sprintf("OVPN-%d", i)
		exit := append(mihomoOpenVPNProxyNamed(name, prof, capMTU, hsTimeout), kv{"dialer-proxy", quoted(baseName)})
		proxies = append(proxies, exit)
		relayNames = append(relayNames, name)
	}

	var b strings.Builder
	b.WriteString("# generated by xehn (openvpn concurrent race)\n")
	fmt.Fprintf(&b, "mixed-port: %d\n", mixedPort)
	b.WriteString("allow-lan: false\n")
	b.WriteString("mode: rule\n")
	b.WriteString("log-level: warning\n")
	b.WriteString("ipv6: false\n")
	fmt.Fprintf(&b, "external-controller: 127.0.0.1:%d\n", apiPort)

	// Route in-race DNS through the WARP base (MATCH,WARP) rather than through
	// any single OpenVPN candidate so a dead OVPN-0 can never stall DNS for
	// probe-base or OVPN-1..N, while proxy-server-nameserver stays domestic for
	// resolving outer endpoints locally.
	proxyDNS := confDNSList(renderOpts)
	if len(proxyDNS) == 0 {
		proxyDNS = []string{"223.5.5.5", "119.29.29.29", "1.1.1.1"}
	}
	b.WriteString("dns:\n  enable: true\n  ipv6: false\n  respect-rules: true\n  proxy-server-nameserver:\n")
	for _, s := range proxyDNS {
		fmt.Fprintf(&b, "    - %s\n", s)
	}
	b.WriteString("  nameserver:\n    - 1.1.1.1\n    - 1.0.0.1\n")

	b.WriteString("listeners:\n")
	fmt.Fprintf(&b, "  - name: probe-base\n    type: mixed\n    port: %d\n    listen: 127.0.0.1\n    proxy: %q\n", basePort, baseName)
	for i, name := range relayNames {
		fmt.Fprintf(&b, "  - name: probe-ovpn-%d\n    type: mixed\n    port: %d\n    listen: 127.0.0.1\n    proxy: %q\n", i, relayPorts[i], name)
	}

	b.WriteString("proxies:\n")
	b.WriteString(renderProxiesYAML(proxies))
	b.WriteString("\nproxy-groups:\n")
	fmt.Fprintf(&b, "  - name: %s\n    type: select\n    proxies:\n      - %q\n", mihomoBaseGroup, baseName)
	b.WriteString("rules:\n")
	fmt.Fprintf(&b, "  - MATCH,%s\n", mihomoBaseGroup)
	return []byte(b.String()), nil
}

// probeBaseOverHTTP verifies the WARP underlay directly through probe-base.
// A passing response confirms the base endpoint is alive even if every VPN Gate
// relay in the batch times out; timing out across window signals a dead base so
// the race cancels early instead of waiting for every OpenVPN timeout.
func probeBaseOverHTTP(ctx context.Context, port int, window time.Duration) (time.Duration, error) {
	if window <= 0 {
		window = openvpnBaseProbeTimeoutWG
	}
	pctx, cancel := context.WithTimeout(ctx, window)
	defer cancel()

	proxyURL := mustParseURL("http://127.0.0.1:" + strconv.Itoa(port))
	tr := &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		// Do NOT follow 301/302 redirects (e.g. http://1.1.1.1/cdn-cgi/trace ->
		// https://1.1.1.1/cdn-cgi/trace): a 301 from Cloudflare's edge already
		// proves the WARP underlay carried a full TCP+HTTP round-trip; following
		// it into a second TLS 1.3 handshake doubled cold-probe latency and
		// caused healthy 200-350ms endpoints to time out.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// Use Cloudflare's literal edge trace URL first (zero DNS round-trip on a
	// cold WireGuard/MASQUE handshake, ~1ms beyond the WARP exit), falling back
	// to gstatic generate_204 on alternating retries.
	targets := []string{
		"http://1.1.1.1/cdn-cgi/trace",
		"http://www.gstatic.com/generate_204",
	}
	var lastErr error
	for attempt := 0; pctx.Err() == nil; attempt++ {
		target := targets[attempt%len(targets)]
		reqCtx, reqCancel := context.WithTimeout(pctx, openvpnBaseProbeReqTimeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, target, nil)
		if err != nil {
			reqCancel()
			return 0, err
		}
		start := time.Now()
		resp, err := client.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			reqCancel()
			if resp.StatusCode == http.StatusNoContent || (resp.StatusCode >= 200 && resp.StatusCode < 400) {
				return time.Since(start), nil
			}
			err = fmt.Errorf("HTTP %d", resp.StatusCode)
		} else {
			reqCancel()
		}
		lastErr = err
		select {
		case <-pctx.Done():
		case <-time.After(350 * time.Millisecond):
		}
	}
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	if lastErr == nil {
		lastErr = pctx.Err()
	}
	return 0, fmt.Errorf("WARP 基础端点探活超时（%s）: %w", window, lastErr)
}

// warmupOpenVPNQuiet is the quiet, immediately-cancellable variant of
// warmupOpenVPN used by concurrent race workers.
func warmupOpenVPNQuiet(ctx context.Context, port int, window time.Duration) (time.Duration, error) {
	if window <= 0 {
		window = openvpnWarmupWindow
	}
	wctx, cancel := context.WithTimeout(ctx, window)
	defer cancel()

	proxyURL := mustParseURL("http://127.0.0.1:" + strconv.Itoa(port))
	tr := &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		// Do NOT follow 301/302 redirects (e.g. http://1.1.1.1/cdn-cgi/trace ->
		// https://1.1.1.1/cdn-cgi/trace): a 301 from Cloudflare's edge already
		// proves the WARP underlay carried a full TCP+HTTP round-trip; following
		// it into a second TLS 1.3 handshake doubled cold-probe latency and
		// caused healthy 200-350ms endpoints to time out.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	const target = "http://www.gstatic.com/generate_204"
	started := time.Now()
	var lastErr error
	for wctx.Err() == nil {
		reqCtx, reqCancel := context.WithTimeout(wctx, openvpnWarmupReqTimeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, target, nil)
		if err != nil {
			reqCancel()
			return time.Since(started), err
		}
		resp, err := client.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			reqCancel()
			if resp.StatusCode == http.StatusNoContent || (resp.StatusCode >= 200 && resp.StatusCode < 400) {
				return time.Since(started), nil
			}
			err = fmt.Errorf("HTTP %d", resp.StatusCode)
		} else {
			reqCancel()
		}
		lastErr = err
		select {
		case <-wctx.Done():
		case <-time.After(600 * time.Millisecond):
		}
	}
	if ctx.Err() != nil {
		return time.Since(started), ctx.Err()
	}
	if lastErr == nil {
		lastErr = wctx.Err()
	}
	return time.Since(started), &openvpnHandshakeTimeoutError{window: window, err: lastErr}
}

type openvpnRelayProbeResult struct {
	ok           bool
	bps          int64
	handshakeDur time.Duration
	err          error
}

// probeOpenVPNRaceRelay warms up one candidate OpenVPN tunnel concurrently on
// its dedicated listener port, then acquires speedSem (when non-nil) so only
// one relay downloads 256 KiB across the shared WARP pipe at a time. That keeps
// handshakes 4-way concurrent while measuring each relay's true solo bandwidth
// instead of splitting the WARP pipe 3-4 ways.
func probeOpenVPNRaceRelay(ctx context.Context, port int, warmupWindow time.Duration, speedSem chan struct{}) openvpnRelayProbeResult {
	hsDur, err := warmupOpenVPNQuiet(ctx, port, warmupWindow)
	if err != nil {
		return openvpnRelayProbeResult{handshakeDur: hsDur, err: err}
	}
	if speedSem != nil {
		select {
		case speedSem <- struct{}{}:
			defer func() { <-speedSem }()
		case <-ctx.Done():
			return openvpnRelayProbeResult{handshakeDur: hsDur, err: ctx.Err()}
		}
	}
	bps, received, perr := probeThroughputCtx(ctx, port, openvpnRaceSpeedBytes, openvpnRaceSpeedTimeout)
	if perr == nil && bps > 0 {
		return openvpnRelayProbeResult{
			ok:           true,
			bps:          bps,
			handshakeDur: hsDur,
		}
	}
	// A slow-but-working relay may hit the 6s cap before all 256 KiB arrive;
	// if it moved >=16 KiB cleanly while the race is still active, keep it as a
	// measured slow candidate instead of misclassifying it as dead.
	if ctx.Err() == nil && received >= openvpnRacePartialMinBytes && bps > 0 {
		return openvpnRelayProbeResult{
			ok:           true,
			bps:          bps,
			handshakeDur: hsDur,
		}
	}
	if perr == nil {
		perr = fmt.Errorf("测速结果为空")
	}
	return openvpnRelayProbeResult{
		ok:           false,
		bps:          bps,
		handshakeDur: hsDur,
		err:          fmt.Errorf("吞吐探测失败: %w", perr),
	}
}

type openvpnRaceConfig struct {
	baseEndpoint    string
	pinID           string
	minBps          int64
	acceptSlow      bool
	fastGraceWindow time.Duration
	slowGraceWindow time.Duration
	pinGraceWindow  time.Duration
	logf            func(string)
}

type openvpnRaceCandidate struct {
	node         vpnGateNode
	bps          int64
	handshakeDur time.Duration
}

type openvpnRaceOutcome struct {
	baseAlive bool
	baseDead  bool
	baseErr   error
	winners   []openvpnRaceCandidate
	failedIDs []string
	measured  []openvpnRaceCandidate
	lastErr   error
}

type relayRaceResult struct {
	idx  int
	node vpnGateNode
	res  openvpnRelayProbeResult
}

// runOpenVPNRace coordinates the concurrent base liveness probe and N relay
// probes, applying the speed-selection grace window so fast peers can compete
// on real throughput without ever stalling on dead relays.
func runOpenVPNRace(
	ctx context.Context,
	batch []vpnGateNode,
	cfg openvpnRaceConfig,
	probeBase func(context.Context) (time.Duration, error),
	probeRelay func(context.Context, int, vpnGateNode) openvpnRelayProbeResult,
) openvpnRaceOutcome {
	if len(batch) == 0 {
		return openvpnRaceOutcome{}
	}
	if cfg.fastGraceWindow <= 0 {
		cfg.fastGraceWindow = openvpnRaceGraceWindow
	}
	if cfg.slowGraceWindow <= 0 {
		cfg.slowGraceWindow = openvpnRaceSlowGraceWindow
	}
	if cfg.pinGraceWindow <= 0 {
		cfg.pinGraceWindow = openvpnRacePinGraceWindow
	}
	if cfg.minBps <= 0 {
		cfg.minBps = openvpnRaceFastBps
	}
	logf := cfg.logf
	if logf == nil {
		logf = func(string) {}
	}

	raceCtx, cancelRace := context.WithCancel(ctx)
	defer cancelRace()

	baseAlive := false
	baseDone := probeBase == nil
	var baseErr error
	if probeBase != nil {
		// Warm and verify the WARP base first so cold WG/AWG/MASQUE handshakes
		// are never contended by 4 simultaneous OpenVPN dials, and a dead base
		// fails fast without launching or blaming any OpenVPN relay.
		lat, err := probeBase(raceCtx)
		baseDone = true
		if err != nil {
			baseErr = err
			if ctx.Err() != nil {
				return openvpnRaceOutcome{lastErr: ctx.Err()}
			}
			if cfg.baseEndpoint != "" {
				logf(fmt.Sprintf("基础端点 %s 探活超时，跳过本批并切换基础端点", cfg.baseEndpoint))
			}
			return openvpnRaceOutcome{
				baseAlive: false,
				baseDead:  true,
				baseErr:   baseErr,
				lastErr:   baseErr,
			}
		}
		baseAlive = true
		if cfg.baseEndpoint != "" {
			logf(fmt.Sprintf("基础端点 %s 探活通过（%dms）", cfg.baseEndpoint, lat.Milliseconds()))
		}
	}

	relayCh := make(chan relayRaceResult, len(batch))
	var wg sync.WaitGroup
	pinIdx := -1
	for i, n := range batch {
		if cfg.pinID != "" && n.id() == cfg.pinID {
			pinIdx = i
		}
		wg.Add(1)
		go func(idx int, node vpnGateNode) {
			defer wg.Done()
			res := probeRelay(raceCtx, idx, node)
			relayCh <- relayRaceResult{idx: idx, node: node, res: res}
		}(i, n)
	}

	var (
		graceTimer *time.Timer
		graceCh    <-chan time.Time
		graceKind  string
	)
	stopGrace := func() {
		if graceTimer != nil {
			graceTimer.Stop()
			graceTimer = nil
			graceCh = nil
			graceKind = ""
		}
	}
	setGrace := func(kind string, d time.Duration) {
		stopGrace()
		graceTimer = time.NewTimer(d)
		graceCh = graceTimer.C
		graceKind = kind
	}
	defer stopGrace()

	remaining := len(batch)
	pinPending := pinIdx >= 0
	var lastErr error
	var winners []openvpnRaceCandidate
	var failedIDs []string
	var measured []openvpnRaceCandidate

	hasQualifyingWinner := func() bool {
		for _, w := range winners {
			if cfg.acceptSlow || w.bps >= cfg.minBps {
				return true
			}
		}
		return false
	}

	recordRelay := func(rr relayRaceResult) (stopNow bool) {
		remaining--
		if rr.idx == pinIdx {
			pinPending = false
		}
		if rr.res.bps > 0 {
			measured = append(measured, openvpnRaceCandidate{
				node:         rr.node,
				bps:          rr.res.bps,
				handshakeDur: rr.res.handshakeDur,
			})
		}
		if rr.res.ok {
			baseAlive = true
			cand := openvpnRaceCandidate{
				node:         rr.node,
				bps:          rr.res.bps,
				handshakeDur: rr.res.handshakeDur,
			}
			winners = append(winners, cand)
			if rr.idx == pinIdx {
				logf(fmt.Sprintf("指定节点 %s 建连测速 ≈ %d KB/s（%.1fs）",
					rr.node.id(), cand.bps/1024, rr.res.handshakeDur.Seconds()))
				return true
			}
			qualifying := cfg.acceptSlow || cand.bps >= cfg.minBps
			if qualifying {
				if pinPending {
					logf(fmt.Sprintf("备用节点 %s 测速 ≈ %d KB/s（%.1fs），继续等待指定节点…",
						rr.node.id(), cand.bps/1024, rr.res.handshakeDur.Seconds()))
					if graceKind != "pin" && remaining > 0 {
						setGrace("pin", cfg.pinGraceWindow)
					}
				} else if graceKind != "fast" && remaining > 0 {
					setGrace("fast", cfg.fastGraceWindow)
					logf(fmt.Sprintf("节点 %s 测速达标（≈%d KB/s，%.1fs），等待 %.0fs 比较同批节点…",
						rr.node.id(), cand.bps/1024, rr.res.handshakeDur.Seconds(), cfg.fastGraceWindow.Seconds()))
				} else {
					logf(fmt.Sprintf("节点 %s 测速 ≈ %d KB/s（%.1fs）",
						rr.node.id(), cand.bps/1024, rr.res.handshakeDur.Seconds()))
				}
			} else {
				logf(fmt.Sprintf("节点 %s 已建连但偏慢（≈%d KB/s，%.1fs），继续等待更快节点…",
					rr.node.id(), cand.bps/1024, rr.res.handshakeDur.Seconds()))
				if graceKind == "" && remaining > 0 {
					if pinPending {
						setGrace("pin", cfg.pinGraceWindow)
					} else {
						setGrace("slow", cfg.slowGraceWindow)
					}
				}
			}
		} else {
			if rr.res.err != nil {
				lastErr = rr.res.err
			}
			failedIDs = append(failedIDs, rr.node.id())
			if rr.idx == pinIdx && len(winners) > 0 && remaining > 0 {
				if hasQualifyingWinner() {
					setGrace("fast", cfg.fastGraceWindow)
				} else {
					setGrace("slow", cfg.slowGraceWindow)
				}
			}
		}
		return remaining <= 0
	}

loop:
	for remaining > 0 {
		select {
		case <-ctx.Done():
			lastErr = ctx.Err()
			break loop
		case rr := <-relayCh:
			if recordRelay(rr) {
				break loop
			}
		case <-graceCh:
			stopGrace()
			break loop
		}
	}

	cancelRace()
	wg.Wait()

	// Drain any results that finished right at the cutoff so we neither drop a
	// faster winner nor skip recording its measured speed.
	for {
		select {
		case rr := <-relayCh:
			if rr.res.bps > 0 {
				measured = append(measured, openvpnRaceCandidate{
					node:         rr.node,
					bps:          rr.res.bps,
					handshakeDur: rr.res.handshakeDur,
				})
			}
			if rr.res.ok {
				baseAlive = true
				winners = append(winners, openvpnRaceCandidate{
					node:         rr.node,
					bps:          rr.res.bps,
					handshakeDur: rr.res.handshakeDur,
				})
			}
		default:
			goto drained
		}
	}
drained:
	sortRaceWinners(winners, cfg.pinID)
	baseDead := baseDone && baseErr != nil && !baseAlive && len(winners) == 0
	if baseDead {
		// Base endpoint itself failed: do not falsely blame innocent OpenVPN relays.
		failedIDs = nil
		if lastErr == nil {
			lastErr = baseErr
		}
	}
	return openvpnRaceOutcome{
		baseAlive: baseAlive,
		baseDead:  baseDead,
		baseErr:   baseErr,
		winners:   winners,
		failedIDs: failedIDs,
		measured:  measured,
		lastErr:   lastErr,
	}
}

func sortRaceWinners(winners []openvpnRaceCandidate, pinID string) {
	sort.SliceStable(winners, func(i, j int) bool {
		a, b := winners[i], winners[j]
		if pinID != "" {
			ap, bp := a.node.id() == pinID, b.node.id() == pinID
			if ap != bp {
				return ap
			}
		}
		if a.bps != b.bps {
			return a.bps > b.bps
		}
		return a.handshakeDur < b.handshakeDur
	})
}

type cappedLogBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func (b *cappedLogBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.buf.Len() < b.max {
		rem := b.max - b.buf.Len()
		if len(p) < rem {
			rem = len(p)
		}
		_, _ = b.buf.Write(p[:rem])
	}
	return len(p), nil
}

func (b *cappedLogBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(b.buf.String())
}

// raceOpenVPNBatch launches one temporary headless mihomo core for (ce, batch),
// probes the WARP base and all relays in batch concurrently, records measured
// speeds and relay failures, stops the temporary core, and returns winners
// ranked fastest-first.
func raceOpenVPNBatch(
	ctx context.Context,
	opts options,
	ce cachedEndpoint,
	run protoRun,
	bin, cDir, label string,
	batch []vpnGateNode,
	logf func(string),
) (openvpnRaceOutcome, error) {
	if len(batch) == 0 {
		return openvpnRaceOutcome{}, fmt.Errorf("竞速批次为空")
	}
	if logf == nil {
		logf = func(msg string) { stageMsg(fmt.Sprintf("[%s] %s", label, msg)) }
	}
	ports, err := pickFreePorts(3 + len(batch))
	if err != nil {
		return openvpnRaceOutcome{}, err
	}
	apiPort, mixedPort, basePort := ports[0], ports[1], ports[2]
	relayPorts := ports[3:]

	cfgYAML, err := renderOpenVPNRaceConfig(opts, ce, run, batch, apiPort, mixedPort, basePort, relayPorts)
	if err != nil {
		return openvpnRaceOutcome{}, err
	}

	raceDir, err := os.MkdirTemp(cDir, "race-*")
	if err != nil {
		return openvpnRaceOutcome{}, fmt.Errorf("创建竞速临时目录失败: %w", err)
	}
	defer os.RemoveAll(raceDir)

	raceLog := &cappedLogBuf{max: 4096}
	rc, err := core.New(core.Config{
		BinaryPath:      bin,
		WorkDir:         raceDir,
		MixedPort:       mixedPort,
		APIPort:         apiPort,
		TUN:             false,
		TieCoreToClient: opts.coreLog != nil,
		// Capture into memory only so no log file handle stays locked in raceDir
		// on Windows when os.RemoveAll cleans up after Stop.
		LogWriter: raceLog,
	})
	if err != nil {
		return openvpnRaceOutcome{}, err
	}
	if err := rc.WriteConfig(cfgYAML); err != nil {
		return openvpnRaceOutcome{}, err
	}
	if err := rc.Start(); err != nil {
		return openvpnRaceOutcome{}, err
	}
	defer func() { _ = rc.Stop() }()

	readyCtx, cancelReady := context.WithTimeout(ctx, 10*time.Second)
	err = rc.WaitReady(readyCtx)
	cancelReady()
	if err != nil {
		if detail := raceLog.String(); detail != "" {
			return openvpnRaceOutcome{}, fmt.Errorf("竞速核心启动失败: %w (%s)", err, detail)
		}
		return openvpnRaceOutcome{}, fmt.Errorf("竞速核心启动失败: %w", err)
	}

	ids := make([]string, 0, len(batch))
	for _, n := range batch {
		ids = append(ids, n.id())
	}
	logf(fmt.Sprintf("基础端点 %s 并发竞速 %d 个出口节点（%s）…", ce.Endpoint, len(batch), strings.Join(ids, ", ")))

	baseWindow := openvpnBaseProbeTimeoutFor(run)
	warmupWindow := openvpnWarmupWindowFor(run)
	// Serialize payload speed downloads across the shared WARP pipe while
	// keeping OpenVPN handshakes 4-way concurrent.
	speedSem := make(chan struct{}, 1)
	outcome := runOpenVPNRace(
		ctx,
		batch,
		openvpnRaceConfig{
			baseEndpoint:    ce.Endpoint,
			pinID:           opts.openvpnNodePin,
			minBps:          openvpnRaceFastBps,
			acceptSlow:      opts.openvpnAcceptSlow,
			fastGraceWindow: openvpnRaceGraceWindow,
			slowGraceWindow: openvpnRaceSlowGraceWindow,
			pinGraceWindow:  openvpnRacePinGraceWindow,
			logf:            logf,
		},
		func(pctx context.Context) (time.Duration, error) {
			return probeBaseOverHTTP(pctx, basePort, baseWindow)
		},
		func(pctx context.Context, idx int, _ vpnGateNode) openvpnRelayProbeResult {
			return probeOpenVPNRaceRelay(pctx, relayPorts[idx], warmupWindow, speedSem)
		},
	)

	// Persist every speed measurement from this batch so subsequent connects
	// and auto-repairs benefit from all concurrent observations.
	for _, m := range outcome.measured {
		rememberVPNGateSpeed(m.node.id(), m.bps)
	}
	for _, id := range outcome.failedIDs {
		markVPNGateFailed(id)
	}
	return outcome, nil
}
