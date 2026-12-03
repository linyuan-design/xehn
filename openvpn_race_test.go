package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sampleOVPNProfile(ip string, port int) string {
	return "client\ndev tun\nproto tcp\nremote " + ip + " " + strconvItoa(port) + "\n" +
		"<ca>\nFAKECA\n</ca>\n<cert>\nFAKECERT\n</cert>\n<key>\nFAKEKEY\n</key>\n"
}

func strconvItoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digits [20]byte
	i := len(digits)
	for n > 0 {
		i--
		digits[i] = byte('0' + n%10)
		n /= 10
	}
	return string(digits[i:])
}

func fakeRelay(cc, ip string, port int) vpnGateNode {
	return vpnGateNode{
		HostName:     "vpn-" + ip,
		IP:           ip,
		Port:         port,
		Proto:        "tcp",
		CountryShort: cc,
		Profile:      sampleOVPNProfile(ip, port),
	}
}

func TestPickFreePortsDistinct(t *testing.T) {
	ports, err := pickFreePorts(7)
	if err != nil {
		t.Fatalf("pickFreePorts: %v", err)
	}
	if len(ports) != 7 {
		t.Fatalf("got %d ports, want 7", len(ports))
	}
	seen := map[int]bool{}
	for _, p := range ports {
		if p <= 0 || seen[p] {
			t.Fatalf("invalid or duplicate port %d in %v", p, ports)
		}
		seen[p] = true
	}
}

func TestSplitOpenVPNBatchesRespectsCountryBoundary(t *testing.T) {
	relays := []vpnGateNode{
		fakeRelay("TH", "1.1.1.1", 443),
		fakeRelay("TH", "1.1.1.2", 443),
		fakeRelay("TH", "1.1.1.1", 443), // duplicate
		{IP: "9.9.9.9", Port: 443, CountryShort: "TH", Profile: "invalid"},
		fakeRelay("JP", "2.2.2.1", 995),
		fakeRelay("JP", "2.2.2.2", 995),
		fakeRelay("KR", "3.3.3.1", 995),
		fakeRelay("KR", "3.3.3.2", 995),
		fakeRelay("US", "4.4.4.1", 443),
	}

	batches := splitOpenVPNBatches(relays, "TH", 4)
	if len(batches) != 3 {
		t.Fatalf("got %d batches, want 3", len(batches))
	}
	if len(batches[0]) != 2 || batches[0][0].CountryShort != "TH" || batches[0][1].CountryShort != "TH" {
		t.Fatalf("batch 0 should contain only TH relays, got %+v", batches[0])
	}
	if len(batches[1]) != 4 {
		t.Fatalf("batch 1 should have 4 abroad relays, got %d", len(batches[1]))
	}
	if len(batches[2]) != 1 || batches[2][0].CountryShort != "US" {
		t.Fatalf("batch 2 should have 1 remaining US relay, got %+v", batches[2])
	}

	autoBatches := splitOpenVPNBatches(relays, "", 4)
	if len(autoBatches) != 2 || len(autoBatches[0]) != 4 || len(autoBatches[1]) != 3 {
		t.Fatalf("auto mode batches = %d (%d, %d), want 2 (4, 3)", len(autoBatches), len(autoBatches[0]), len(autoBatches[1]))
	}
}

func TestRenderOpenVPNRaceConfigStructure(t *testing.T) {
	opts := options{
		proto:       protoAWG,
		openvpnMode: true,
		tunMode:     true, // must stay headless in race config
		mtu:         1280,
		dnsLeak:     true,
	}
	run := mustParseProto(protoAWG)
	ce := cachedEndpoint{Endpoint: "8.35.211.99:2408"}
	batch := []vpnGateNode{
		fakeRelay("JP", "125.14.137.233", 1595),
		fakeRelay("KR", "121.143.66.52", 995),
	}
	raw, err := renderOpenVPNRaceConfig(opts, ce, run, batch, 19090, 17890, 17900, []int{17901, 17902})
	if err != nil {
		t.Fatalf("renderOpenVPNRaceConfig: %v", err)
	}
	yml := string(raw)
	for _, want := range []string{
		"mixed-port: 17890",
		"external-controller: 127.0.0.1:19090",
		"respect-rules: true",
		"name: probe-base",
		"port: 17900",
		"name: probe-ovpn-0",
		"port: 17901",
		"name: probe-ovpn-1",
		"port: 17902",
		`name: "OVPN-0"`,
		`name: "OVPN-1"`,
		`dialer-proxy: "AWG WARP"`,
		"handshake-timeout: 16",
		"MATCH,WARP",
	} {
		if !strings.Contains(yml, want) {
			t.Fatalf("race config missing %q:\n%s", want, yml)
		}
	}
	if strings.Contains(yml, "tun:\n") {
		t.Fatalf("race config must not enable TUN:\n%s", yml)
	}
}

func TestRunOpenVPNRaceGraceWindowPicksFastestNotJustFirst(t *testing.T) {
	batch := []vpnGateNode{
		fakeRelay("JP", "10.0.0.1", 443), // finishes first, medium speed
		fakeRelay("JP", "10.0.0.2", 443), // finishes 50ms later, fastest
		fakeRelay("JP", "10.0.0.3", 443), // dead / hangs until cancelled
		fakeRelay("JP", "10.0.0.4", 443), // fails fast
	}
	start := time.Now()
	out := runOpenVPNRace(
		context.Background(),
		batch,
		openvpnRaceConfig{
			baseEndpoint:    "8.35.211.99:2408",
			minBps:          150 * 1024,
			fastGraceWindow: 160 * time.Millisecond,
			slowGraceWindow: 400 * time.Millisecond,
		},
		func(ctx context.Context) (time.Duration, error) {
			time.Sleep(10 * time.Millisecond)
			return 10 * time.Millisecond, nil
		},
		func(ctx context.Context, idx int, _ vpnGateNode) openvpnRelayProbeResult {
			switch idx {
			case 0:
				time.Sleep(25 * time.Millisecond)
				return openvpnRelayProbeResult{ok: true, bps: 220 * 1024, handshakeDur: 25 * time.Millisecond}
			case 1:
				time.Sleep(80 * time.Millisecond)
				return openvpnRelayProbeResult{ok: true, bps: 950 * 1024, handshakeDur: 80 * time.Millisecond}
			case 2:
				<-ctx.Done()
				return openvpnRelayProbeResult{err: ctx.Err()}
			default:
				time.Sleep(15 * time.Millisecond)
				return openvpnRelayProbeResult{err: errors.New("AUTH_FAILED")}
			}
		},
	)
	elapsed := time.Since(start)
	if !out.baseAlive || out.baseDead {
		t.Fatalf("unexpected base status: alive=%v dead=%v", out.baseAlive, out.baseDead)
	}
	if len(out.winners) != 2 {
		t.Fatalf("got %d winners, want 2", len(out.winners))
	}
	if out.winners[0].node.id() != batch[1].id() || out.winners[1].node.id() != batch[0].id() {
		t.Fatalf("winner order = [%s, %s], want [%s, %s]",
			out.winners[0].node.id(), out.winners[1].node.id(), batch[1].id(), batch[0].id())
	}
	if elapsed > 600*time.Millisecond {
		t.Fatalf("race waited too long (%s); dead peer should be cancelled on grace cutoff", elapsed)
	}
}

func TestRunOpenVPNRaceExitsImmediatelyWhenAllDone(t *testing.T) {
	batch := []vpnGateNode{
		fakeRelay("KR", "10.1.0.1", 995),
		fakeRelay("KR", "10.1.0.2", 995),
	}
	start := time.Now()
	out := runOpenVPNRace(
		context.Background(),
		batch,
		openvpnRaceConfig{
			minBps:          150 * 1024,
			fastGraceWindow: 2 * time.Second,
		},
		func(ctx context.Context) (time.Duration, error) { return 5 * time.Millisecond, nil },
		func(ctx context.Context, idx int, _ vpnGateNode) openvpnRelayProbeResult {
			time.Sleep(time.Duration(idx+1) * 15 * time.Millisecond)
			return openvpnRelayProbeResult{ok: true, bps: int64(300+idx*400) * 1024, handshakeDur: 20 * time.Millisecond}
		},
	)
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("should exit immediately when all relays finish, took %s", elapsed)
	}
	if len(out.winners) != 2 || out.winners[0].node.id() != batch[1].id() {
		t.Fatalf("unexpected winners: %+v", out.winners)
	}
}

func TestRunOpenVPNRaceSlowRelayWaitsForFasterPeer(t *testing.T) {
	batch := []vpnGateNode{
		fakeRelay("JP", "10.2.0.1", 443), // slow working
		fakeRelay("JP", "10.2.0.2", 443), // fast arriving after slow
		fakeRelay("JP", "10.2.0.3", 443), // hangs dead
	}
	out := runOpenVPNRace(
		context.Background(),
		batch,
		openvpnRaceConfig{
			minBps:          150 * 1024,
			fastGraceWindow: 80 * time.Millisecond,
			slowGraceWindow: 500 * time.Millisecond,
		},
		func(ctx context.Context) (time.Duration, error) { return 5 * time.Millisecond, nil },
		func(ctx context.Context, idx int, _ vpnGateNode) openvpnRelayProbeResult {
			switch idx {
			case 0:
				time.Sleep(15 * time.Millisecond)
				return openvpnRelayProbeResult{ok: true, bps: 40 * 1024, handshakeDur: 15 * time.Millisecond}
			case 1:
				time.Sleep(160 * time.Millisecond)
				return openvpnRelayProbeResult{ok: true, bps: 720 * 1024, handshakeDur: 160 * time.Millisecond}
			default:
				<-ctx.Done()
				return openvpnRelayProbeResult{err: ctx.Err()}
			}
		},
	)
	if len(out.winners) != 2 || out.winners[0].node.id() != batch[1].id() {
		t.Fatalf("fast peer should beat earlier slow peer, got winners=%+v", out.winners)
	}
}

func TestRunOpenVPNRaceDeadBaseFastFailsWithoutBlacklistingRelays(t *testing.T) {
	batch := []vpnGateNode{
		fakeRelay("JP", "10.3.0.1", 443),
		fakeRelay("JP", "10.3.0.2", 443),
		fakeRelay("JP", "10.3.0.3", 443),
		fakeRelay("JP", "10.3.0.4", 443),
	}
	start := time.Now()
	out := runOpenVPNRace(
		context.Background(),
		batch,
		openvpnRaceConfig{
			baseEndpoint:    "162.159.195.82:500",
			minBps:          150 * 1024,
			fastGraceWindow: 200 * time.Millisecond,
		},
		func(ctx context.Context) (time.Duration, error) {
			time.Sleep(45 * time.Millisecond)
			return 0, errors.New("base probe timeout")
		},
		func(ctx context.Context, _ int, _ vpnGateNode) openvpnRelayProbeResult {
			<-ctx.Done()
			return openvpnRelayProbeResult{err: ctx.Err()}
		},
	)
	if elapsed := time.Since(start); elapsed > 400*time.Millisecond {
		t.Fatalf("dead base should abort quickly, took %s", elapsed)
	}
	if !out.baseDead || out.baseAlive {
		t.Fatalf("expected baseDead=true baseAlive=false, got dead=%v alive=%v", out.baseDead, out.baseAlive)
	}
	if len(out.failedIDs) != 0 {
		t.Fatalf("dead base must not poison OpenVPN failure memory, got failedIDs=%v", out.failedIDs)
	}
}

func TestRunOpenVPNRaceConfirmedBaseMarksDeadRelaysFailed(t *testing.T) {
	batch := []vpnGateNode{
		fakeRelay("TH", "10.4.0.1", 443),
		fakeRelay("TH", "10.4.0.2", 443),
	}
	out := runOpenVPNRace(
		context.Background(),
		batch,
		openvpnRaceConfig{baseEndpoint: "8.35.211.99:2408"},
		func(ctx context.Context) (time.Duration, error) { return 10 * time.Millisecond, nil },
		func(ctx context.Context, _ int, _ vpnGateNode) openvpnRelayProbeResult {
			time.Sleep(25 * time.Millisecond)
			return openvpnRelayProbeResult{err: errors.New("handshake timeout")}
		},
	)
	if !out.baseAlive || out.baseDead {
		t.Fatalf("expected baseAlive=true baseDead=false, got alive=%v dead=%v", out.baseAlive, out.baseDead)
	}
	if len(out.winners) != 0 || len(out.failedIDs) != 2 {
		t.Fatalf("expected 0 winners and 2 failed relays, got winners=%d failed=%v", len(out.winners), out.failedIDs)
	}
}

func TestRunOpenVPNRacePinnedNodePriorityAndFallback(t *testing.T) {
	batch := []vpnGateNode{
		fakeRelay("JP", "10.5.0.1", 443), // pinned
		fakeRelay("JP", "10.5.0.2", 443), // faster fallback
	}

	// Subcase A: pinned node succeeds slightly after fallback -> pinned node still wins.
	outA := runOpenVPNRace(
		context.Background(),
		batch,
		openvpnRaceConfig{
			pinID:           batch[0].id(),
			minBps:          150 * 1024,
			fastGraceWindow: 50 * time.Millisecond,
			pinGraceWindow:  250 * time.Millisecond,
		},
		func(ctx context.Context) (time.Duration, error) { return 5 * time.Millisecond, nil },
		func(ctx context.Context, idx int, _ vpnGateNode) openvpnRelayProbeResult {
			if idx == 1 {
				time.Sleep(15 * time.Millisecond)
				return openvpnRelayProbeResult{ok: true, bps: 900 * 1024, handshakeDur: 15 * time.Millisecond}
			}
			time.Sleep(85 * time.Millisecond)
			return openvpnRelayProbeResult{ok: true, bps: 200 * 1024, handshakeDur: 85 * time.Millisecond}
		},
	)
	if len(outA.winners) < 1 || outA.winners[0].node.id() != batch[0].id() {
		t.Fatalf("subcase A: pinned node should win when alive, got %+v", outA.winners)
	}

	// Subcase B: pinned node hangs dead past pinGraceWindow -> ready fallback wins cleanly.
	outB := runOpenVPNRace(
		context.Background(),
		batch,
		openvpnRaceConfig{
			pinID:           batch[0].id(),
			minBps:          150 * 1024,
			fastGraceWindow: 50 * time.Millisecond,
			pinGraceWindow:  120 * time.Millisecond,
		},
		func(ctx context.Context) (time.Duration, error) { return 5 * time.Millisecond, nil },
		func(ctx context.Context, idx int, _ vpnGateNode) openvpnRelayProbeResult {
			if idx == 1 {
				time.Sleep(15 * time.Millisecond)
				return openvpnRelayProbeResult{ok: true, bps: 650 * 1024, handshakeDur: 15 * time.Millisecond}
			}
			<-ctx.Done()
			return openvpnRelayProbeResult{err: ctx.Err()}
		},
	)
	if len(outB.winners) != 1 || outB.winners[0].node.id() != batch[1].id() {
		t.Fatalf("subcase B: ready fallback should win when pinned node hangs, got %+v", outB.winners)
	}
}

func TestProbeBaseOverHTTPDoesNotFollowRedirect(t *testing.T) {
	// Mock HTTP proxy that immediately returns 301 -> https://1.1.1.1/cdn-cgi/trace.
	// If probeBaseOverHTTP tried to follow the redirect, it would issue a second
	// CONNECT request (which this mock rejects / fails the test).
	var reqCount int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqCount++
		if r.Method == http.MethodConnect {
			t.Errorf("probeBaseOverHTTP must not follow 301 redirect into HTTPS CONNECT")
			http.Error(w, "no connect", http.StatusBadGateway)
			return
		}
		w.Header().Set("Location", "https://1.1.1.1/cdn-cgi/trace")
		w.WriteHeader(http.StatusMovedPermanently)
	}))
	defer srv.Close()

	port := srv.Listener.Addr().(*net.TCPAddr).Port
	lat, err := probeBaseOverHTTP(context.Background(), port, 2*time.Second)
	if err != nil {
		t.Fatalf("probeBaseOverHTTP failed on 301 response: %v", err)
	}
	if reqCount != 1 {
		t.Fatalf("expected exactly 1 request without following redirect, got %d", reqCount)
	}
	if lat < 0 {
		t.Fatalf("invalid latency: %v", lat)
	}
}

// TestLiveOpenVPNConcurrentRace exercises real mihomo + WARP + VPN Gate racing
// in an isolated temp home when XEHN_LIVE_SMOKE=1 is set.
func TestLiveOpenVPNConcurrentRace(t *testing.T) {
	if os.Getenv("XEHN_LIVE_SMOKE") != "1" {
		t.Skip("set XEHN_LIVE_SMOKE=1 to run live network smoke test")
	}
	srcDir := os.Getenv("XEHN_LIVE_SRC_DIR")
	mihomoBin := os.Getenv("XEHN_LIVE_MIHOMO")
	if srcDir == "" || mihomoBin == "" {
		t.Fatal("XEHN_LIVE_SRC_DIR and XEHN_LIVE_MIHOMO must be set")
	}

	tmpHome := t.TempDir()
	for _, name := range []string{"warpscout-account.json", "vpngate-nodes-v2.json"} {
		raw, err := os.ReadFile(filepath.Join(srcDir, name))
		if err != nil {
			t.Fatalf("copy %s: %v", name, err)
		}
		if err := os.WriteFile(filepath.Join(tmpHome, name), raw, 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	t.Setenv("WARP_CLIENT_HOME", tmpHome)
	cDir, err := coreDir()
	if err != nil {
		t.Fatalf("coreDir: %v", err)
	}
	if err := os.MkdirAll(cDir, 0o755); err != nil {
		t.Fatalf("mkdir coreDir: %v", err)
	}

	prevStage := connectStage
	connectStage = func(msg string) { t.Logf("[stage %s] %s", time.Now().Format("15:04:05.000"), msg) }
	defer func() { connectStage = prevStage }()

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	opts := options{
		proto:          protoAWG,
		openvpnMode:    true,
		mtu:            1280,
		dnsLeak:        true,
		timeoutSec:     2,
		tunnelParallel: defaultTunnelJobs,
		perSubnet:      5,
		earlyStop:      2,
		mixedPort:      17890,
		apiPort:        19090,
		noProxy:        true,
		noGuard:        true,
		corePath:       mihomoBin,
	}
	if err := ensureAccount(ctx, opts); err != nil {
		t.Fatalf("ensureAccount: %v", err)
	}
	results, run, err := runCachedScan(ctx, opts)
	if err != nil {
		t.Fatalf("runCachedScan: %v", err)
	}
	var workingBases []cachedEndpoint
	for _, ce := range results {
		if ce.Working && ce.Endpoint != "" {
			workingBases = append(workingBases, ce)
		}
	}
	if len(workingBases) == 0 {
		t.Fatal("no working AWG endpoint found in scan")
	}
	t.Logf("found %d working AWG bases, top: %s", len(workingBases), workingBases[0].Endpoint)

	nodes, _ := loadVPNGateCache()
	relays := vpnGateCandidates(ctx, nodes, "", "", 12)
	if len(relays) < 3 {
		t.Fatalf("need at least 3 cached relays, got %d", len(relays))
	}

	// Subtest 1: Dead OVPN-0 (cloned valid PEM certs pointing at TEST-NET-2
	// blackhole 198.51.100.1:443) + 3 real cached relays on a live WARP base.
	// Proves dead OVPN-0 does NOT stall probe-base or OVPN-1..3, and real
	// concurrent speed racing picks the fastest live relay quickly.
	deadRelay := relays[0]
	deadRelay.CountryShort = "XX"
	deadRelay.IP = "198.51.100.1"
	deadRelay.Port = 443
	deadLines := strings.Split(deadRelay.Profile, "\n")
	for i, ln := range deadLines {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(ln)), "remote ") {
			deadLines[i] = "remote 198.51.100.1 443"
			break
		}
	}
	deadRelay.Profile = strings.Join(deadLines, "\n")
	batch := []vpnGateNode{deadRelay, relays[0], relays[1], relays[2]}
	var workingBase cachedEndpoint
	var out openvpnRaceOutcome
	var elapsed time.Duration
	for idx := 0; idx < len(workingBases) && idx < 3; idx++ {
		workingBase = workingBases[idx]
		t0 := time.Now()
		var rerr error
		out, rerr = raceOpenVPNBatch(ctx, opts, workingBase, run, mihomoBin, cDir, "LIVE-RACE", batch, func(s string) {
			t.Logf("[race %s] %s", time.Now().Format("15:04:05.000"), s)
		})
		elapsed = time.Since(t0)
		if rerr != nil {
			t.Fatalf("raceOpenVPNBatch live: %v", rerr)
		}
		if !out.baseDead {
			break
		}
		t.Logf("cached base %s went dark (%v), rotating to next base…", workingBase.Endpoint, out.baseErr)
	}
	t.Logf("Subtest 1 finished in %s: baseAlive=%v baseDead=%v baseErr=%v lastErr=%v winners=%d failed=%v",
		elapsed.Round(time.Millisecond), out.baseAlive, out.baseDead, out.baseErr, out.lastErr, len(out.winners), out.failedIDs)
	for i, w := range out.winners {
		t.Logf("  winner[%d]: %s (%s) speed=%d KB/s handshake=%s",
			i, w.node.id(), w.node.CountryShort, w.bps/1024, w.handshakeDur.Round(time.Millisecond))
	}
	if !out.baseAlive || out.baseDead {
		t.Fatalf("expected live base, got alive=%v dead=%v", out.baseAlive, out.baseDead)
	}
	if len(out.winners) == 0 {
		t.Fatalf("expected at least 1 live winner from top 3 cached relays")
	}

	// Subtest 2: Full clean handoff right after Subtest 1 (iterating winners
	// fastest-first just like runConnectOpenVPN) + clean disconnect.
	var (
		st   clientState
		serr error
	)
	t2 := time.Now()
	for _, w := range out.winners {
		handoffOpts := opts
		winNode := w.node
		handoffOpts.openvpnNode = &winNode
		handoffOpts.openvpnAcceptSlow = true
		handoffOpts.openvpnRaceVerifiedBps = w.bps
		st, serr = startAndVerify(ctx, handoffOpts, workingBase, run, mihomoBin, cDir, "LIVE-HANDOFF", nil)
		if serr == nil {
			break
		}
		t.Logf("handoff winner %s failed (%v), trying next winner…", winNode.id(), serr)
	}
	if serr != nil {
		t.Fatalf("clean handoff startAndVerify failed on all %d winners: %v", len(out.winners), serr)
	}
	t.Logf("Subtest 2 (clean handoff) succeeded in %s: exit=%s country=%s bps=%d KB/s",
		time.Since(t2).Round(time.Millisecond), st.ExitIP, st.Country, st.MeasuredBps/1024)
	if st.CorePID > 0 {
		_ = saveState(st)
		_ = runDisconnectCmd(context.Background(), opts)
	}

	// Subtest 3: Dead WARP base fast-fail (~8s) without blacklisting relays.
	deadBase := cachedEndpoint{Endpoint: "198.51.100.2:2408", IP: "198.51.100.2", Working: true}
	t1 := time.Now()
	outDead, err := raceOpenVPNBatch(ctx, opts, deadBase, run, mihomoBin, cDir, "LIVE-DEAD-BASE", batch, func(s string) {
		t.Logf("[deadbase %s] %s", time.Now().Format("15:04:05.000"), s)
	})
	deadElapsed := time.Since(t1)
	if err != nil {
		t.Fatalf("raceOpenVPNBatch dead base: %v", err)
	}
	t.Logf("Subtest 3 (dead base) finished in %s: baseAlive=%v baseDead=%v failedIDs=%v",
		deadElapsed.Round(time.Millisecond), outDead.baseAlive, outDead.baseDead, outDead.failedIDs)
	if !outDead.baseDead || len(outDead.failedIDs) != 0 {
		t.Fatalf("expected baseDead=true and empty failedIDs, got baseDead=%v failedIDs=%v", outDead.baseDead, outDead.failedIDs)
	}
	if deadElapsed > 13*time.Second {
		t.Fatalf("dead base took too long (%s), should fast-fail around ~8-10s", deadElapsed)
	}
}
