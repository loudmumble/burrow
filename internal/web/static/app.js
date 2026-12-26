function dashboard() {
  return {
    sessions: [],
    selected: null,
    selectedSessionData: null,
    tunnels: [],
    routes: [],
    listeners: [],
    token: null,
    newTunnel: { direction: 'local', listen: '', remote: '', protocol: 'tcp' },
    newRoute: { cidr: '' },
    newListener: { transport: 'raw', addr: '0.0.0.0:11601', tls: true },
    listenerLoading: false,
    // Payload gen state
    payloadGen: { transport: 'raw', server: '', os: 'linux', arch: 'amd64', expiry: '72h', use_garble: false },
    payloadLoading: false,
    payloadStatus: '',
    connected: false,
    errorMessage: '',
    serverFingerprint: '',
    fpCopied: false,

    // Auth & UI feedback state
    authValid: false,
    authTokenInput: '',
    statusMessage: '',
    _errorTimer: null,
    _statusTimer: null,
    modalError: '',
    modalSuccess: '',
    operatorTokenCopied: false,
    _es: null,
    _pollTimer: null,
    _lastListenerDefaultAddr: '0.0.0.0:11601',

    // TUN state
    tunLoading: false,

    // TAP state
    tapLoading: false,
    newTapCidr: '',
    newTapAgentIface: '',
    newTapRelayPorts: '',

    // SOCKS5 state
    socksLoading: false,
    newSocksListen: '127.0.0.1:1080',
    newSocksUser: '',
    newSocksPass: '',

    // Reverse SOCKS5 state
    rsocksLoading: false,
    newRsocksListen: '127.0.0.1:1080',
    newRsocksUser: '',
    newRsocksPass: '',

    // Chained SOCKS5 state
    socksChainIds: [],
    socksChainListen: '127.0.0.1:1090',
    socksChainLoading: false,

    // HTTP tunnel clients state
    tunnelClients: [],
    newTunnelClient: { server_url: '', key: '', socks_addr: '127.0.0.1:1080', secure: false },
    tunnelClientLoading: false,

    // Exec state
    execInput: '',
    execOutput: null,
    execError: '',
    execLoading: false,

    // Download state
    downloadPath: '',
    downloadResult: null,
    downloadFileName: '',
    downloadSize: '',
    downloadError: '',
    downloadLoading: false,
    _downloadData: null,

    // Upload state
    uploadPath: '',
    uploadFileData: null,
    uploadFileName: '',
    uploadFileSize: 0,
    uploadError: '',
    uploadSuccess: '',
    uploadLoading: false,

    // Sleep state
    sleepSeconds: 30,
    sleepLoading: false,

    // Upgrade state
    upgradePath: '',
    upgradeFileData: null,
    upgradeLoading: false,
    upgradeStatus: '',

    // Phase 4: Topology, Hosts, Profiles, Scan, Label/Lock, RBAC & Rotation state
    currentOperator: { name: '', role: '' },
    operatorsList: [],
    newOperator: { name: '', role: 'operator' },
    createdOperatorToken: '',
    sharedEntries: [],
    newSharedEntry: { type: 'finding', host: '', data: '' },
    teamTab: 'team',
    auditLogList: [],
    topologyText: '',
    topologyLoading: false,
    hostNotesList: [],
    newHostNote: { ip: '', note: '' },
    profilesList: [],
    newProfileName: '',
    sessionLabelInput: '',
    sessionLockedBy: '',
    scanCidr: '',
    scanPorts: '22,80,443,445,3389',
    scanResults: [],
    suggestedRoutes: [],
    scanLoading: false,
    rotateGracePeriod: '24h',
    rotateLoading: false,
    rotateStatus: '',

    // ── Helpers ──────────────────────────────────────────────────────────────

    canWrite() {
      const role = (this.currentOperator && this.currentOperator.role) ? this.currentOperator.role.toLowerCase() : '';
      return !role || (role !== 'viewer' && role !== 'observer');
    },

    formatBytes(n) {
      if (!n || n === 0) return '0 B';
      const units = ['B', 'KB', 'MB', 'GB', 'TB'];
      const i = Math.min(Math.floor(Math.log(n) / Math.log(1024)), units.length - 1);
      return (n / Math.pow(1024, i)).toFixed(1) + ' ' + units[i];
    },

    timeAgo(ts) {
      if (!ts) return '—';
      const diff = Date.now() - new Date(ts).getTime();
      const secs = Math.floor(diff / 1000);
      if (secs < 10) return 'just now';
      if (secs < 60) return secs + 's ago';
      const mins = Math.floor(secs / 60);
      if (mins < 60) return mins + 'm ago';
      const hrs = Math.floor(mins / 60);
      if (hrs < 24) return hrs + 'h ago';
      const days = Math.floor(hrs / 24);
      return days + 'd ago';
    },

    osIcon(os) {
      if (!os) return '◌';
      const lower = os.toLowerCase();
      if (lower.includes('linux')) return '🐧';
      if (lower.includes('windows') || lower.includes('win')) return '🪟';
      if (lower.includes('darwin') || lower.includes('mac')) return '🍎';
      if (lower.includes('freebsd') || lower.includes('bsd')) return '👹';
      if (lower.includes('android')) return '🤖';
      return '◌';
    },

    directionBadgeClass(dir) {
      const map = { local: 'badge badge-local', remote: 'badge badge-remote', reverse: 'badge badge-reverse', relay: 'badge badge-reverse' };
      return map[dir] || 'badge badge-local';
    },

    protoBadgeClass(proto) {
      const map = { tcp: 'badge badge-tcp', udp: 'badge badge-udp' };
      return map[proto] || 'badge badge-tcp';
    },

    truncateId(id) {
      if (!id) return '';
      return id.length > 14 ? id.substring(0, 14) + '…' : id;
    },

    formatScanPorts(h) {
      if (!h) return '—';
      const ports = h.open_ports || h.OpenPorts || [];
      const svcs = h.services || h.Services || [];
      if (ports.length > 0) {
        return ports.map((p, idx) => {
          const svc = svcs[idx];
          return svc ? (p + '/' + svc) : String(p);
        }).join(', ');
      }
      if (svcs.length > 0) return svcs.join(', ');
      return '—';
    },

    async copyToClipboard(text) {
      if (!text) return false;
      if (navigator.clipboard && window.isSecureContext) {
        try {
          await navigator.clipboard.writeText(text);
          return true;
        } catch (e) {
          // Fall back to textarea copy below.
        }
      }
      try {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.setAttribute('readonly', '');
        ta.style.position = 'fixed';
        ta.style.left = '-9999px';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        const ok = document.execCommand('copy');
        ta.remove();
        return ok;
      } catch (e) {
        return false;
      }
    },

    async copyFingerprint() {
      if (!this.serverFingerprint) return;
      const ok = await this.copyToClipboard(this.serverFingerprint);
      if (ok) {
        this.fpCopied = true;
        setTimeout(() => { this.fpCopied = false; }, 2000);
      } else {
        this.showError('Clipboard copy blocked by browser; copy manually: ' + this.serverFingerprint);
      }
    },

    async copyCreatedToken() {
      if (!this.createdOperatorToken) return;
      const ok = await this.copyToClipboard(this.createdOperatorToken);
      if (ok) {
        this.operatorTokenCopied = true;
        setTimeout(() => { this.operatorTokenCopied = false; }, 2000);
      }
    },

    clearModalMessages() {
      this.modalError = '';
      this.modalSuccess = '';
    },

    // ── Init & Auth ──────────────────────────────────────────────────────────

    init() {
      const urlParams = new URLSearchParams(window.location.search);
      if (urlParams.has('token')) {
        this.token = urlParams.get('token');
        localStorage.setItem('burrow_token', this.token);
        window.history.replaceState({}, document.title, window.location.pathname);
      } else {
        this.token = localStorage.getItem('burrow_token');
      }
      this.bootstrap();
    },

    async bootstrap() {
      const ok = await this.fetchSessions();
      if (!ok) {
        if (!this.authValid) this.openAuthModal();
        return;
      }
      this.fetchServerInfo();
      this.fetchListeners();
      this.fetchOperators();
      this.connectSSE();
      this.startPolling();
    },

    startPolling() {
      this.stopPolling();
      this._pollTimer = setInterval(() => {
        if (!this.authValid) return;
        this.fetchSessions();
        this.fetchListeners();
      }, 5000);
    },

    stopPolling() {
      if (this._pollTimer) {
        clearInterval(this._pollTimer);
        this._pollTimer = null;
      }
    },

    openAuthModal() {
      this.clearModalMessages();
      this.authTokenInput = this.token || '';
      const dlg = document.getElementById('auth-modal');
      if (dlg && !dlg.open) dlg.showModal();
    },

    async submitAuthToken() {
      const trimmed = (this.authTokenInput || '').trim();
      if (!trimmed) return;
      this.clearModalMessages();
      this.token = trimmed;
      localStorage.setItem('burrow_token', trimmed);
      const ok = await this.fetchSessions({ inModal: true });
      if (ok) {
        this.dismissError();
        const dlg = document.getElementById('auth-modal');
        if (dlg && dlg.open) dlg.close();
        this.fetchServerInfo();
        this.fetchListeners();
        this.fetchOperators();
        this.connectSSE();
        this.startPolling();
        this.showStatus('Authenticated.');
      }
    },

    clearAuthToken() {
      this.token = null;
      this.authValid = false;
      this.authTokenInput = '';
      localStorage.removeItem('burrow_token');
      this.stopPolling();
      this.disconnectSSE();
      this.sessions = [];
      this.listeners = [];
      this.clearSelectedSession();
      this.currentOperator = { name: '', role: '' };
      const dlg = document.getElementById('auth-modal');
      if (dlg && dlg.open) dlg.close();
    },

    authHeaders(extra) {
      const h = Object.assign({}, extra || {});
      if (this.token) h['Authorization'] = 'Bearer ' + this.token;
      return h;
    },

    showError(msg) {
      this.errorMessage = msg;
      if (this._errorTimer) clearTimeout(this._errorTimer);
      this._errorTimer = setTimeout(() => {
        if (this.errorMessage === msg) this.errorMessage = '';
      }, 15000);
    },

    dismissError() {
      this.errorMessage = '';
      if (this._errorTimer) {
        clearTimeout(this._errorTimer);
        this._errorTimer = null;
      }
    },

    showStatus(msg) {
      this.statusMessage = msg;
      if (this._statusTimer) clearTimeout(this._statusTimer);
      this._statusTimer = setTimeout(() => {
        if (this.statusMessage === msg) this.statusMessage = '';
      }, 6000);
    },

    dismissStatus() {
      this.statusMessage = '';
      if (this._statusTimer) {
        clearTimeout(this._statusTimer);
        this._statusTimer = null;
      }
    },

    async handleFetchError(res, context, opts) {
      const inModal = opts && opts.inModal;
      if (res.ok) return false;
      let detail = '';
      try {
        const ct = res.headers.get('Content-Type') || '';
        if (ct.includes('application/json')) {
          const body = await res.json();
          if (body && body.error) detail = body.error;
        } else {
          const txt = (await res.text()).trim();
          if (txt && txt.length < 300) detail = txt;
        }
      } catch (_) {}

      if (res.status === 401) {
        this.authValid = false;
        this.stopPolling();
        this.disconnectSSE();
        const msg = detail || 'Authentication failed (401). Enter a valid API token.';
        if (inModal) {
          this.modalError = msg;
        } else {
          this.showError(msg);
          this.openAuthModal();
        }
        return true;
      }

      const fullMsg = detail ? (context + ': ' + detail) : (context + ': server returned status ' + res.status);
      if (inModal) {
        this.modalError = fullMsg;
      } else {
        this.showError(fullMsg);
      }
      return true;
    },

    // ── API calls ─────────────────────────────────────────────────────────────

    async fetchServerInfo() {
      try {
        const res = await fetch('/api/info', { headers: this.authHeaders() });
        if (!res.ok) return;
        const data = await res.json();
        this.serverFingerprint = (data && data.fingerprint) ? data.fingerprint : '';
      } catch (e) {
        console.error('fetch server info:', e);
      }
    },

    async fetchSessions(opts) {
      try {
        const res = await fetch('/api/sessions', { headers: this.authHeaders() });
        if (await this.handleFetchError(res, 'Fetch sessions', opts)) return false;
        this.authValid = true;
        this.sessions = await res.json() || [];
        if (this.selected) {
          const found = this.sessions.find(s => s.id === this.selected) || null;
          if (!found) {
            this.clearSelectedSession();
          } else {
            this.selectedSessionData = found;
          }
        }
        return true;
      } catch (e) {
        const msg = 'Cannot reach server. If using HTTPS with a self-signed certificate, open the server URL directly in your browser and accept the certificate first.';
        if (opts && opts.inModal) {
          this.modalError = msg;
        } else {
          this.showError(msg);
        }
        console.error('fetch sessions:', e);
        return false;
      }
    },

    async fetchListeners() {
      try {
        const res = await fetch('/api/listeners', { headers: this.authHeaders() });
        if (!res.ok) return;
        this.listeners = await res.json() || [];
      } catch (e) {
        console.error('fetch listeners:', e);
      }
    },

    _defaultAddrForTransport(t, tls) {
      switch (t) {
        case 'raw': return '0.0.0.0:11601';
        case 'ws': return tls ? '0.0.0.0:8443' : '0.0.0.0:8080';
        case 'http': return tls ? '0.0.0.0:443' : '0.0.0.0:80';
        case 'grpc': return '0.0.0.0:443';
        case 'quic': return '0.0.0.0:4433';
        case 'dns': return '0.0.0.0:53';
        case 'doh': return tls ? '0.0.0.0:443' : '0.0.0.0:8053';
        case 'icmp': return '0.0.0.0';
        default: return '0.0.0.0:11601';
      }
    },

    onListenerTransportChange() {
      const t = this.newListener.transport;
      if (t === 'dns' || t === 'icmp') {
        this.newListener.tls = false;
      } else if (t === 'quic') {
        this.newListener.tls = true;
      }
      const nextDefault = this._defaultAddrForTransport(t, this.newListener.tls);
      if (!this.newListener.addr || this.newListener.addr === this._lastListenerDefaultAddr) {
        this.newListener.addr = nextDefault;
      }
      this._lastListenerDefaultAddr = nextDefault;
    },

    onListenerTLSChange() {
      const nextDefault = this._defaultAddrForTransport(this.newListener.transport, this.newListener.tls);
      if (!this.newListener.addr || this.newListener.addr === this._lastListenerDefaultAddr) {
        this.newListener.addr = nextDefault;
      }
      this._lastListenerDefaultAddr = nextDefault;
    },

    async addListener() {
      this.listenerLoading = true;
      try {
        const res = await fetch('/api/listeners', {
          method: 'POST',
          headers: this.authHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify(this.newListener),
        });
        if (await this.handleFetchError(res, 'Add listener')) return;
        await this.fetchListeners();
        this.newListener = { transport: 'raw', addr: '0.0.0.0:11601', tls: true };
        this._lastListenerDefaultAddr = '0.0.0.0:11601';
      } catch (e) {
        this.showError('Failed to add listener: ' + e.message);
      } finally {
        this.listenerLoading = false;
      }
    },

    async removeListener(id) {
      try {
        const res = await fetch('/api/listeners/' + id, {
          method: 'DELETE',
          headers: this.authHeaders(),
        });
        if (await this.handleFetchError(res, 'Remove listener')) return;
        await this.fetchListeners();
      } catch (e) {
        this.showError('Failed to remove listener: ' + e.message);
      }
    },

    async genPayload() {
      if (!this.payloadGen.server) { this.showError('Server address is required'); return; }
      this.payloadLoading = true;
      this.payloadStatus = 'Building...';
      try {
        const res = await fetch('/api/payload/gen', {
          method: 'POST',
          headers: this.authHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify(this.payloadGen),
        });
        if (!res.ok) {
          const err = await res.json().catch(() => ({ error: 'build failed' }));
          this.payloadStatus = 'Error: ' + (err.error || 'unknown');
          return;
        }
        const cd = res.headers.get('Content-Disposition') || '';
        const match = cd.match(/filename="([^"]+)"/);
        const filename = match ? match[1] : 'burrow-agent';
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
        this.payloadStatus = 'Downloaded: ' + filename;
        await this.fetchListeners();
      } catch (e) {
        this.payloadStatus = 'Error: ' + e.message;
      } finally {
        this.payloadLoading = false;
      }
    },

    clearSelectedSession() {
      this.selected = null;
      this.selectedSessionData = null;
      this.tunnels = [];
      this.routes = [];
      this.sessionLabelInput = '';
      this.sessionLockedBy = '';
      this.execInput = '';
      this.execOutput = null;
      this.execError = '';
      this.downloadPath = '';
      this.downloadResult = null;
      this.downloadFileName = '';
      this.downloadSize = '';
      this.downloadError = '';
      this._downloadData = null;
      this.uploadPath = '';
      this.uploadFileData = null;
      this.uploadFileName = '';
      this.uploadFileSize = 0;
      this.uploadError = '';
      this.uploadSuccess = '';
      this.scanResults = [];
      this.suggestedRoutes = [];
    },

    async selectSession(id, opts) {
      const preserveInputs = opts && opts.preserveInputs;
      const switching = this.selected !== id;
      if (switching) {
        this.clearSelectedSession();
      }
      this.selected = id;
      this.selectedSessionData = this.sessions.find(s => s.id === id) || null;
      if (!preserveInputs) {
        this.sessionLabelInput = (this.selectedSessionData && this.selectedSessionData.label) ? this.selectedSessionData.label : '';
      }
      try {
        const reqOpts = { headers: this.authHeaders() };
        const [tRes, rRes, lRes, sRes] = await Promise.all([
          fetch('/api/sessions/' + id + '/tunnels', reqOpts),
          fetch('/api/sessions/' + id + '/routes', reqOpts),
          fetch('/api/sessions/' + id + '/lock', reqOpts),
          fetch('/api/sessions/' + id + '/scan', reqOpts)
        ]);
        if (this.selected !== id) return;
        if (await this.handleFetchError(tRes, 'Fetch tunnels')) return;
        if (await this.handleFetchError(rRes, 'Fetch routes')) return;
        const tData = await tRes.json();
        const rData = await rRes.json();
        if (this.selected !== id) return;
        this.tunnels = Array.isArray(tData) ? tData : [];
        this.routes = Array.isArray(rData) ? rData : [];
        if (lRes.ok) {
          const lockData = await lRes.json();
          if (this.selected === id) this.sessionLockedBy = lockData.locked_by || '';
        }
        if (sRes.ok) {
          const scanData = await sRes.json();
          if (this.selected === id) this.scanResults = Array.isArray(scanData) ? scanData : [];
        }
      } catch (e) {
        if (this.selected === id) {
          this.showError('Failed to load session details. Check your connection and certificate.');
        }
        console.error('fetch detail:', e);
      }
    },

    disconnectSSE() {
      if (this._es) {
        try { this._es.close(); } catch (_) {}
        this._es = null;
      }
      this.connected = false;
    },

    connectSSE() {
      this.disconnectSSE();
      let url = '/api/events';
      if (this.token) url += '?token=' + encodeURIComponent(this.token);
      const es = new EventSource(url);
      this._es = es;
      es.onopen = () => {
        if (this._es !== es) return;
        this.connected = true;
      };
      es.onmessage = (e) => {
        if (this._es !== es) return;
        try {
          const evt = JSON.parse(e.data);
          if (!evt || !evt.type) return;
          if (evt.type.startsWith('session.') || evt.type.startsWith('socks5.') || evt.type.startsWith('rsocks5.') || evt.type.startsWith('tap.') || evt.type.startsWith('tun.')) {
            this.fetchSessions();
          }
          if (evt.type.startsWith('tunnel.') || evt.type.startsWith('route.') || evt.type.startsWith('socks5.') || evt.type.startsWith('rsocks5.') || evt.type.startsWith('tap.') || evt.type.startsWith('tun.')) {
            if (this.selected && (!evt.session_id || evt.session_id === this.selected)) {
              this.selectSession(this.selected, { preserveInputs: true });
            }
          }
        } catch (err) {
          console.error('sse parse:', err);
        }
      };
      es.onerror = () => {
        if (this._es !== es) return;
        this.connected = false;
        if (es.readyState === EventSource.CLOSED) {
          this.disconnectSSE();
          this.fetchSessions().then(ok => {
            if (ok && !this._es) setTimeout(() => { if (this.authValid && !this._es) this.connectSSE(); }, 3000);
          });
        }
      };
    },

    async addTunnel() {
      if (!this.selected) return;
      const sid = this.selected;
      try {
        const res = await fetch('/api/sessions/' + sid + '/tunnels', {
          method: 'POST',
          headers: Object.assign({ 'Content-Type': 'application/json' }, this.authHeaders()),
          body: JSON.stringify({
            direction: this.newTunnel.direction,
            listen: this.newTunnel.listen.trim(),
            remote: this.newTunnel.remote.trim(),
            protocol: this.newTunnel.protocol
          })
        });
        if (await this.handleFetchError(res, 'Add tunnel')) return;
        this.newTunnel = { direction: 'local', listen: '', remote: '', protocol: 'tcp' };
        if (this.selected === sid) this.selectSession(sid, { preserveInputs: true });
      } catch (e) {
        this.showError('Failed to add tunnel. Check your connection.');
        console.error('add tunnel:', e);
      }
    },

    async removeTunnel(id) {
      if (!this.selected) return;
      const sid = this.selected;
      try {
        const res = await fetch('/api/sessions/' + sid + '/tunnels/' + id, {
          method: 'DELETE',
          headers: this.authHeaders()
        });
        if (await this.handleFetchError(res, 'Remove tunnel')) return;
        if (this.selected === sid) this.selectSession(sid, { preserveInputs: true });
      } catch (e) {
        this.showError('Failed to remove tunnel. Check your connection.');
        console.error('remove tunnel:', e);
      }
    },

    async stopTunnel(id) {
      if (!this.selected) return;
      const sid = this.selected;
      try {
        const res = await fetch('/api/sessions/' + sid + '/tunnels/' + id + '/stop', {
          method: 'POST',
          headers: this.authHeaders()
        });
        if (await this.handleFetchError(res, 'Stop tunnel')) return;
        if (this.selected === sid) this.selectSession(sid, { preserveInputs: true });
      } catch (e) {
        this.showError('Failed to stop tunnel. Check your connection.');
        console.error('stop tunnel:', e);
      }
    },

    async startTunnel(id) {
      if (!this.selected) return;
      const sid = this.selected;
      try {
        const res = await fetch('/api/sessions/' + sid + '/tunnels/' + id + '/start', {
          method: 'POST',
          headers: this.authHeaders()
        });
        if (await this.handleFetchError(res, 'Start tunnel')) return;
        if (this.selected === sid) this.selectSession(sid, { preserveInputs: true });
      } catch (e) {
        this.showError('Failed to start tunnel. Check your connection.');
        console.error('start tunnel:', e);
      }
    },

    async addRoute() {
      if (!this.selected) return;
      const sid = this.selected;
      try {
        const res = await fetch('/api/sessions/' + sid + '/routes', {
          method: 'POST',
          headers: Object.assign({ 'Content-Type': 'application/json' }, this.authHeaders()),
          body: JSON.stringify({ cidr: this.newRoute.cidr.trim() })
        });
        if (await this.handleFetchError(res, 'Add route')) return;
        this.newRoute = { cidr: '' };
        if (this.selected === sid) this.selectSession(sid, { preserveInputs: true });
      } catch (e) {
        this.showError('Failed to add route. Check your connection.');
        console.error('add route:', e);
      }
    },

    async removeRoute(cidr) {
      if (!this.selected) return;
      const sid = this.selected;
      try {
        const res = await fetch('/api/sessions/' + sid + '/routes/' + encodeURIComponent(cidr), {
          method: 'DELETE',
          headers: this.authHeaders()
        });
        if (await this.handleFetchError(res, 'Remove route')) return;
        if (this.selected === sid) this.selectSession(sid, { preserveInputs: true });
      } catch (e) {
        this.showError('Failed to remove route. Check your connection.');
        console.error('remove route:', e);
      }
    },

    // ── TUN controls ─────────────────────────────────────────────────────────

    async startTun() {
      if (!this.selected) return;
      this.tunLoading = true;
      try {
        const res = await fetch('/api/sessions/' + this.selected + '/tun', {
          method: 'POST',
          headers: this.authHeaders()
        });
        if (await this.handleFetchError(res, 'Start TUN')) return;
        await this.fetchSessions();
      } catch (e) {
        this.showError('Failed to start TUN interface.');
        console.error('start tun:', e);
      } finally {
        this.tunLoading = false;
      }
    },

    async stopTun() {
      if (!this.selected) return;
      this.tunLoading = true;
      try {
        const res = await fetch('/api/sessions/' + this.selected + '/tun', {
          method: 'DELETE',
          headers: this.authHeaders()
        });
        if (await this.handleFetchError(res, 'Stop TUN')) return;
        await this.fetchSessions();
      } catch (e) {
        this.showError('Failed to stop TUN interface.');
        console.error('stop tun:', e);
      } finally {
        this.tunLoading = false;
      }
    },

    async startTap() {
      if (!this.selected) return;
      this.tapLoading = true;
      try {
        const body = { cidr: this.newTapCidr.trim() };
        if (this.newTapAgentIface.trim()) {
          body.agent_iface = this.newTapAgentIface.trim();
        }
        if (this.newTapRelayPorts.trim()) {
          const ports = this.newTapRelayPorts.split(',').map(p => {
            const s = p.trim();
            if (s.includes(':')) {
              const [l, f] = s.split(':');
              return { listen: parseInt(l, 10), forward: parseInt(f, 10) };
            }
            return { listen: parseInt(s, 10), forward: parseInt(s, 10) };
          }).filter(p => !isNaN(p.listen) && !isNaN(p.forward));
          if (ports.length > 0) body.relay_ports = ports;
        }
        const res = await fetch('/api/sessions/' + this.selected + '/tap', {
          method: 'POST',
          headers: Object.assign({ 'Content-Type': 'application/json' }, this.authHeaders()),
          body: JSON.stringify(body)
        });
        if (await this.handleFetchError(res, 'Start TAP')) return;
        await this.fetchSessions();
      } catch (e) {
        this.showError('Failed to start TAP interface.');
        console.error('start tap:', e);
      } finally {
        this.tapLoading = false;
      }
    },

    async stopTap() {
      if (!this.selected) return;
      this.tapLoading = true;
      try {
        const res = await fetch('/api/sessions/' + this.selected + '/tap', {
          method: 'DELETE',
          headers: this.authHeaders()
        });
        if (await this.handleFetchError(res, 'Stop TAP')) return;
        await this.fetchSessions();
      } catch (e) {
        this.showError('Failed to stop TAP interface.');
        console.error('stop tap:', e);
      } finally {
        this.tapLoading = false;
      }
    },

    async startSocks() {
      if (!this.selected) return;
      this.socksLoading = true;
      try {
        const body = { listen: this.newSocksListen.trim() };
        if (this.newSocksUser.trim()) body.username = this.newSocksUser.trim();
        if (this.newSocksPass) body.password = this.newSocksPass;
        const res = await fetch('/api/sessions/' + this.selected + '/socks5', {
          method: 'POST',
          headers: Object.assign({ 'Content-Type': 'application/json' }, this.authHeaders()),
          body: JSON.stringify(body)
        });
        if (await this.handleFetchError(res, 'Start SOCKS5')) return;
        await this.fetchSessions();
      } catch (e) {
        this.showError('Failed to start SOCKS5 proxy.');
        console.error('start socks:', e);
      } finally {
        this.socksLoading = false;
      }
    },

    async stopSocks() {
      if (!this.selected) return;
      this.socksLoading = true;
      try {
        const res = await fetch('/api/sessions/' + this.selected + '/socks5', {
          method: 'DELETE',
          headers: this.authHeaders()
        });
        if (await this.handleFetchError(res, 'Stop SOCKS5')) return;
        await this.fetchSessions();
      } catch (e) {
        this.showError('Failed to stop SOCKS5 proxy.');
        console.error('stop socks:', e);
      } finally {
        this.socksLoading = false;
      }
    },

    async startRsocks() {
      if (!this.selected) return;
      this.rsocksLoading = true;
      try {
        const res = await fetch('/api/sessions/' + this.selected + '/rsocks5', {
          method: 'POST',
          headers: Object.assign({ 'Content-Type': 'application/json' }, this.authHeaders()),
          body: JSON.stringify({
            listen: this.newRsocksListen.trim(),
            username: this.newRsocksUser.trim(),
            password: this.newRsocksPass
          })
        });
        if (await this.handleFetchError(res, 'Start Reverse SOCKS5')) return;
        await this.fetchSessions();
      } catch (e) {
        this.showError('Failed to start reverse SOCKS5.');
        console.error('start rsocks:', e);
      } finally {
        this.rsocksLoading = false;
      }
    },

    async stopRsocks() {
      if (!this.selected) return;
      this.rsocksLoading = true;
      try {
        const res = await fetch('/api/sessions/' + this.selected + '/rsocks5', {
          method: 'DELETE',
          headers: this.authHeaders()
        });
        if (await this.handleFetchError(res, 'Stop Reverse SOCKS5')) return;
        await this.fetchSessions();
      } catch (e) {
        this.showError('Failed to stop reverse SOCKS5.');
        console.error('stop rsocks:', e);
      } finally {
        this.rsocksLoading = false;
      }
    },

    async disconnectSession() {
      if (!this.selected) return;
      if (!confirm('Disconnect session ' + this.selected + '? The agent may reconnect automatically.')) return;
      try {
        const res = await fetch('/api/sessions/' + this.selected, {
          method: 'DELETE',
          headers: this.authHeaders()
        });
        if (await this.handleFetchError(res, 'Disconnect session')) return;
        this.clearSelectedSession();
        this.showStatus('Session disconnected.');
        await this.fetchSessions();
      } catch (e) {
        this.showError('Failed to disconnect session.');
        console.error('disconnect session:', e);
      }
    },

    async terminateAgent() {
      if (!this.selected) return;
      if (!confirm('Permanently stop agent ' + this.selected + '? The remote process will exit and will not reconnect.')) return;
      try {
        const res = await fetch('/api/sessions/' + this.selected + '/kill', {
          method: 'POST',
          headers: this.authHeaders()
        });
        if (await this.handleFetchError(res, 'Stop agent')) return;
        this.clearSelectedSession();
        this.showStatus('Stop signal sent to agent.');
        await this.fetchSessions();
      } catch (e) {
        this.showError('Failed to stop agent.');
        console.error('stop agent:', e);
      }
    },

    // ── Command execution ────────────────────────────────────────────────────

    async execCommand() {
      if (!this.selected || !this.execInput.trim()) return;
      const sid = this.selected;
      this.execLoading = true;
      this.execOutput = null;
      this.execError = '';
      try {
        const res = await fetch('/api/sessions/' + sid + '/exec', {
          method: 'POST',
          headers: Object.assign({ 'Content-Type': 'application/json' }, this.authHeaders()),
          body: JSON.stringify({ command: this.execInput.trim() })
        });
        if (this.selected !== sid) return;
        if (await this.handleFetchError(res, 'Execute command')) return;
        const data = await res.json();
        if (this.selected !== sid) return;
        this.execOutput = data.output || '';
        this.execError = data.error || '';
      } catch (e) {
        if (this.selected === sid) this.showError('Failed to execute command.');
        console.error('exec:', e);
      } finally {
        this.execLoading = false;
      }
    },

    // ── File download ────────────────────────────────────────────────────────

    async downloadFile() {
      if (!this.selected || !this.downloadPath.trim()) return;
      const sid = this.selected;
      const reqPath = this.downloadPath.trim();
      this.downloadLoading = true;
      this.downloadResult = null;
      this.downloadFileName = '';
      this.downloadSize = '';
      this.downloadError = '';
      this._downloadData = null;
      try {
        const res = await fetch('/api/sessions/' + sid + '/download', {
          method: 'POST',
          headers: Object.assign({ 'Content-Type': 'application/json' }, this.authHeaders()),
          body: JSON.stringify({ file_path: reqPath })
        });
        if (this.selected !== sid) return;
        if (await this.handleFetchError(res, 'Download file')) return;
        const data = await res.json();
        if (this.selected !== sid) return;
        if (data.error) {
          this.downloadError = data.error;
          this.downloadResult = true;
          return;
        }
        this.downloadFileName = data.file_name || reqPath.split(/[/\\]/).pop();
        this.downloadSize = this.formatBytes(data.size || 0);
        this._downloadData = (typeof data.data === 'string') ? data.data : '';
        this.downloadResult = true;
      } catch (e) {
        if (this.selected === sid) this.showError('Failed to download file.');
        console.error('download:', e);
      } finally {
        this.downloadLoading = false;
      }
    },

    saveDownload() {
      if (this._downloadData === null) return;
      try {
        const raw = this._downloadData ? atob(this._downloadData) : '';
        const bytes = new Uint8Array(raw.length);
        for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
        const blob = new Blob([bytes], { type: 'application/octet-stream' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = this.downloadFileName || 'download';
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      } catch (e) {
        this.showError('Failed to save file.');
        console.error('save download:', e);
      }
    },

    // ── File upload ──────────────────────────────────────────────────────────

    handleFileSelect(event) {
      const file = event.target.files[0];
      if (!file) return;
      this.uploadFileName = file.name;
      this.uploadFileSize = file.size || 0;
      const reader = new FileReader();
      reader.onload = () => {
        const res = String(reader.result || '');
        const comma = res.indexOf(',');
        this.uploadFileData = comma >= 0 ? res.slice(comma + 1) : '';
      };
      reader.readAsDataURL(file);
    },

    async uploadFile() {
      if (!this.selected || !this.uploadPath.trim() || this.uploadFileData === null) return;
      const sid = this.selected;
      const destPath = this.uploadPath.trim();
      const useChunked = this.uploadFileSize > 512 * 1024;
      const endpoint = useChunked ? '/upload-chunked' : '/upload';
      this.uploadLoading = true;
      this.uploadError = '';
      this.uploadSuccess = '';
      try {
        const res = await fetch('/api/sessions/' + sid + endpoint, {
          method: 'POST',
          headers: Object.assign({ 'Content-Type': 'application/json' }, this.authHeaders()),
          body: JSON.stringify({
            file_path: destPath,
            data: this.uploadFileData
          })
        });
        if (this.selected !== sid) return;
        if (await this.handleFetchError(res, 'Upload file')) return;
        const data = await res.json();
        if (this.selected !== sid) return;
        if (data.error) {
          this.uploadError = data.error;
          return;
        }
        this.uploadSuccess = 'Uploaded ' + this.formatBytes(data.size || this.uploadFileSize || 0) + ' to ' + destPath;
        this.uploadPath = '';
        this.uploadFileData = null;
        this.uploadFileName = '';
        this.uploadFileSize = 0;
        if (this.$refs && this.$refs.uploadInput) this.$refs.uploadInput.value = '';
      } catch (e) {
        if (this.selected === sid) this.showError('Failed to upload file.');
        console.error('upload:', e);
      } finally {
        this.uploadLoading = false;
      }
    },

    // ── Sleep agent ──────────────────────────────────────────────────────────

    openSleepModal() {
      this.clearModalMessages();
      document.getElementById('sleep-modal').showModal();
    },

    async sleepAgent() {
      if (!this.selected || !this.sleepSeconds || this.sleepSeconds <= 0) return;
      this.clearModalMessages();
      this.sleepLoading = true;
      try {
        const res = await fetch('/api/sessions/' + this.selected + '/sleep', {
          method: 'POST',
          headers: Object.assign({ 'Content-Type': 'application/json' }, this.authHeaders()),
          body: JSON.stringify({ seconds: this.sleepSeconds })
        });
        if (await this.handleFetchError(res, 'Sleep agent', { inModal: true })) return;
        const dlg = document.getElementById('sleep-modal');
        if (dlg && dlg.open) dlg.close();
        this.showStatus('Sleep ' + this.sleepSeconds + 's sent.');
      } catch (e) {
        this.modalError = 'Failed to send sleep.';
        console.error('sleep:', e);
      } finally {
        this.sleepLoading = false;
      }
    },

    // ── Upgrade agent ────────────────────────────────────────────────────────

    openUpgradeModal() {
      this.clearModalMessages();
      this.upgradeStatus = '';
      this.upgradeFileData = null;
      if (this.$refs && this.$refs.upgradeInput) this.$refs.upgradeInput.value = '';
      document.getElementById('upgrade-modal').showModal();
    },

    handleUpgradeFileSelect(event) {
      const file = event.target.files[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = () => {
        const res = String(reader.result || '');
        const comma = res.indexOf(',');
        this.upgradeFileData = comma >= 0 ? res.slice(comma + 1) : '';
      };
      reader.readAsDataURL(file);
    },

    async upgradeAgent() {
      if (!this.selected || !this.upgradeFileData) return;
      this.clearModalMessages();
      this.upgradeLoading = true;
      this.upgradeStatus = '';
      try {
        const res = await fetch('/api/sessions/' + this.selected + '/upgrade', {
          method: 'POST',
          headers: Object.assign({ 'Content-Type': 'application/json' }, this.authHeaders()),
          body: JSON.stringify({ binary: this.upgradeFileData })
        });
        if (await this.handleFetchError(res, 'Upgrade agent', { inModal: true })) return;
        this.upgradeStatus = 'Upgrade sent successfully';
        this.upgradeFileData = null;
        if (this.$refs && this.$refs.upgradeInput) this.$refs.upgradeInput.value = '';
      } catch (e) {
        this.modalError = 'Failed to upgrade agent.';
        console.error('upgrade:', e);
      } finally {
        this.upgradeLoading = false;
      }
    },

    // ── Topology ─────────────────────────────────────────────────────────────

    async openTopology() {
      this.clearModalMessages();
      this.topologyText = '';
      document.getElementById('topology-modal').showModal();
      await this.fetchTopology();
    },

    async fetchTopology() {
      this.clearModalMessages();
      this.topologyLoading = true;
      try {
        const res = await fetch('/api/topology', { headers: this.authHeaders() });
        if (await this.handleFetchError(res, 'Fetch topology', { inModal: true })) return;
        const data = await res.json();
        this.topologyText = data.topology || '';
      } catch (e) {
        this.modalError = 'Failed to fetch topology.';
      } finally {
        this.topologyLoading = false;
      }
    },

    // ── Host notes ───────────────────────────────────────────────────────────

    async openHosts() {
      this.clearModalMessages();
      document.getElementById('hosts-modal').showModal();
      await this.fetchHostNotes();
    },

    async fetchHostNotes() {
      try {
        const res = await fetch('/api/hosts', { headers: this.authHeaders() });
        if (await this.handleFetchError(res, 'Fetch host notes', { inModal: true })) return;
        const data = await res.json();
        this.hostNotesList = Object.keys(data || {}).sort().map(ip => ({ ip, note: data[ip] }));
      } catch (e) {
        console.error('fetch hosts:', e);
      }
    },

    async saveHostNote() {
      const ip = (this.newHostNote.ip || '').trim();
      if (!ip) return;
      this.clearModalMessages();
      try {
        const res = await fetch('/api/hosts/' + encodeURIComponent(ip) + '/note', {
          method: 'POST',
          headers: this.authHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify({ note: this.newHostNote.note || '' })
        });
        if (await this.handleFetchError(res, 'Save host note', { inModal: true })) return;
        this.newHostNote = { ip: '', note: '' };
        this.modalSuccess = 'Saved note for ' + ip;
        await this.fetchHostNotes();
      } catch (e) {
        this.modalError = 'Failed to save host note.';
      }
    },

    async deleteHostNote(ip) {
      if (!ip) return;
      this.clearModalMessages();
      try {
        const res = await fetch('/api/hosts/' + encodeURIComponent(ip) + '/note', {
          method: 'POST',
          headers: this.authHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify({ note: '' })
        });
        if (await this.handleFetchError(res, 'Delete host note', { inModal: true })) return;
        this.modalSuccess = 'Removed note for ' + ip;
        await this.fetchHostNotes();
      } catch (e) {
        this.modalError = 'Failed to delete host note.';
      }
    },

    // ── Profiles ─────────────────────────────────────────────────────────────

    async openProfiles() {
      this.clearModalMessages();
      document.getElementById('profiles-modal').showModal();
      await this.fetchProfiles();
    },

    async fetchProfiles() {
      try {
        const res = await fetch('/api/profiles', { headers: this.authHeaders() });
        if (await this.handleFetchError(res, 'Fetch profiles', { inModal: true })) return;
        const data = await res.json();
        if (Array.isArray(data)) {
          this.profilesList = data.map(p => ({ name: p.name, entries: p.tunnels || p.entries || [] }));
        } else {
          this.profilesList = Object.keys(data || {}).sort().map(name => ({ name, entries: data[name] || [] }));
        }
      } catch (e) {
        console.error('fetch profiles:', e);
      }
    },

    async saveCurrentProfile() {
      const name = (this.newProfileName || '').trim();
      if (!name || !this.selected) return;
      this.clearModalMessages();
      const entries = (this.tunnels || []).map(t => ({
        direction: t.direction, listen_addr: t.listen_addr, remote_addr: t.remote_addr, protocol: t.protocol || 'tcp'
      }));
      try {
        const res = await fetch('/api/profiles/' + encodeURIComponent(name), {
          method: 'POST',
          headers: this.authHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify(entries)
        });
        if (await this.handleFetchError(res, 'Save profile', { inModal: true })) return;
        this.newProfileName = '';
        this.modalSuccess = 'Saved profile "' + name + '" (' + entries.length + ' tunnel' + (entries.length === 1 ? '' : 's') + ').';
        await this.fetchProfiles();
      } catch (e) {
        this.modalError = 'Failed to save profile.';
      }
    },

    async deleteProfile(name) {
      if (!confirm('Delete profile "' + name + '"?')) return;
      this.clearModalMessages();
      try {
        const res = await fetch('/api/profiles/' + encodeURIComponent(name), {
          method: 'DELETE',
          headers: this.authHeaders()
        });
        if (await this.handleFetchError(res, 'Delete profile', { inModal: true })) return;
        this.modalSuccess = 'Deleted profile "' + name + '".';
        await this.fetchProfiles();
      } catch (e) {
        this.modalError = 'Failed to delete profile.';
      }
    },

    async loadProfileToSession(name) {
      if (!this.selected) return;
      this.clearModalMessages();
      try {
        const res = await fetch('/api/sessions/' + this.selected + '/profiles/' + encodeURIComponent(name) + '/load', {
          method: 'POST',
          headers: this.authHeaders()
        });
        if (await this.handleFetchError(res, 'Apply profile', { inModal: true })) return;
        const data = await res.json().catch(() => ({}));
        const results = Array.isArray(data.results) ? data.results : [];
        const failed = results.filter(r => r && r.error);
        const applied = results.length - failed.length;
        if (failed.length > 0) {
          this.modalError = 'Applied ' + applied + ', failed ' + failed.length + ': ' + failed.map(f => f.error).join('; ');
        } else {
          this.modalSuccess = 'Applied profile "' + name + '" (' + applied + ' tunnel' + (applied === 1 ? '' : 's') + ').';
        }
        await Promise.all([this.fetchSessions(), this.selectSession(this.selected, { preserveInputs: true })]);
      } catch (e) {
        this.modalError = 'Failed to apply profile.';
      }
    },

    // ── Session label & lock ─────────────────────────────────────────────────

    async saveSessionLabel() {
      if (!this.selected) return;
      try {
        const res = await fetch('/api/sessions/' + this.selected + '/label', {
          method: 'PUT',
          headers: this.authHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify({ label: this.sessionLabelInput || '' })
        });
        if (await this.handleFetchError(res, 'Set label')) return;
        this.showStatus('Session label updated.');
        await this.fetchSessions();
      } catch (e) {
        this.showError('Failed to set label.');
      }
    },

    async lockSelectedSession() {
      if (!this.selected) return;
      try {
        const res = await fetch('/api/sessions/' + this.selected + '/lock', {
          method: 'POST',
          headers: this.authHeaders()
        });
        if (await this.handleFetchError(res, 'Lock session')) return;
        const data = await res.json();
        this.sessionLockedBy = data.locked_by || '';
      } catch (e) {
        this.showError('Failed to lock session.');
      }
    },

    async unlockSelectedSession() {
      if (!this.selected) return;
      try {
        const res = await fetch('/api/sessions/' + this.selected + '/lock', {
          method: 'DELETE',
          headers: this.authHeaders()
        });
        if (await this.handleFetchError(res, 'Unlock session')) return;
        this.sessionLockedBy = '';
      } catch (e) {
        this.showError('Failed to unlock session.');
      }
    },

    // ── Subnet discovery ─────────────────────────────────────────────────────

    async runSubnetScan() {
      if (!this.selected || !this.scanCidr.trim()) return;
      const sid = this.selected;
      this.scanLoading = true;
      try {
        const ports = (this.scanPorts || '').trim();
        const res = await fetch('/api/sessions/' + sid + '/scan', {
          method: 'POST',
          headers: this.authHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify({ cidr: this.scanCidr.trim(), ports })
        });
        if (this.selected !== sid) return;
        if (await this.handleFetchError(res, 'Subnet scan')) return;
        const data = await res.json();
        if (this.selected !== sid) return;
        this.scanResults = Array.isArray(data) ? data : (data.results || []);
      } catch (e) {
        if (this.selected === sid) this.showError('Failed to run subnet scan.');
      } finally {
        this.scanLoading = false;
      }
    },

    async fetchScanResults() {
      if (!this.selected) return;
      const sid = this.selected;
      try {
        const res = await fetch('/api/sessions/' + sid + '/scan', { headers: this.authHeaders() });
        if (this.selected !== sid) return;
        if (await this.handleFetchError(res, 'Fetch scan results')) return;
        const data = await res.json();
        if (this.selected === sid) this.scanResults = Array.isArray(data) ? data : [];
      } catch (e) {
        console.error('fetch scan:', e);
      }
    },

    async fetchSuggestedRoutes() {
      if (!this.selected) return;
      const sid = this.selected;
      try {
        const res = await fetch('/api/sessions/' + sid + '/scan/suggest', { headers: this.authHeaders() });
        if (this.selected !== sid) return;
        if (await this.handleFetchError(res, 'Suggest routes')) return;
        const data = await res.json();
        if (this.selected !== sid) return;
        this.suggestedRoutes = Array.isArray(data && data.routes) ? data.routes : (Array.isArray(data) ? data : []);
        if (this.suggestedRoutes.length === 0) {
          this.showStatus('No additional routes suggested from scan results.');
        }
      } catch (e) {
        this.showError('Failed to fetch suggested routes.');
      }
    },

    async addSuggestedRoute(cidr) {
      if (!this.selected || !cidr) return;
      const sid = this.selected;
      try {
        const res = await fetch('/api/sessions/' + sid + '/routes', {
          method: 'POST',
          headers: this.authHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify({ cidr })
        });
        if (await this.handleFetchError(res, 'Add suggested route')) return;
        this.suggestedRoutes = this.suggestedRoutes.filter(r => r !== cidr);
        this.showStatus('Added route ' + cidr);
        if (this.selected === sid) this.selectSession(sid, { preserveInputs: true });
      } catch (e) {
        this.showError('Failed to add route ' + cidr);
      }
    },

    async clearScanResults() {
      if (!this.selected) return;
      const sid = this.selected;
      try {
        const res = await fetch('/api/sessions/' + sid + '/scan', {
          method: 'DELETE',
          headers: this.authHeaders()
        });
        if (await this.handleFetchError(res, 'Clear scan')) return;
        if (this.selected === sid) {
          this.scanResults = [];
          this.suggestedRoutes = [];
        }
      } catch (e) {
        this.showError('Failed to clear scan results.');
      }
    },

    // ── Team operators, shared entries & audit log ───────────────────────────

    async openTeam() {
      this.clearModalMessages();
      this.createdOperatorToken = '';
      this.operatorTokenCopied = false;
      document.getElementById('team-modal').showModal();
      await Promise.all([this.fetchOperators(), this.fetchSharedEntries()]);
      if (this.teamTab === 'audit') {
        await this.fetchAuditLog();
      }
    },

    async fetchOperators() {
      try {
        const res = await fetch('/api/operators', { headers: this.authHeaders() });
        if (!res.ok) return;
        const data = await res.json();
        if (data.me) this.currentOperator = data.me;
        this.operatorsList = data.operators || [];
      } catch (e) {
        console.error('fetch operators:', e);
      }
    },

    async createOperator() {
      const name = (this.newOperator.name || '').trim();
      if (!name) return;
      this.clearModalMessages();
      try {
        const res = await fetch('/api/operators', {
          method: 'POST',
          headers: this.authHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify({ name, role: this.newOperator.role })
        });
        if (await this.handleFetchError(res, 'Create operator', { inModal: true })) return;
        const data = await res.json();
        this.createdOperatorToken = data.token || '';
        this.operatorTokenCopied = false;
        this.newOperator = { name: '', role: 'operator' };
        await this.fetchOperators();
      } catch (e) {
        this.modalError = 'Failed to create operator.';
      }
    },

    async removeOperator(name) {
      if (!confirm('Remove operator "' + name + '"?')) return;
      this.clearModalMessages();
      try {
        const res = await fetch('/api/operators/' + encodeURIComponent(name), {
          method: 'DELETE',
          headers: this.authHeaders()
        });
        if (await this.handleFetchError(res, 'Remove operator', { inModal: true })) return;
        this.modalSuccess = 'Removed operator "' + name + '".';
        await this.fetchOperators();
      } catch (e) {
        this.modalError = 'Failed to remove operator.';
      }
    },

    async fetchSharedEntries() {
      try {
        const res = await fetch('/api/loot', { headers: this.authHeaders() });
        if (!res.ok) return;
        this.sharedEntries = await res.json() || [];
      } catch (e) {
        console.error('fetch shared entries:', e);
      }
    },

    async addSharedEntry() {
      if (!this.newSharedEntry.data || !this.newSharedEntry.data.trim()) return;
      this.clearModalMessages();
      try {
        const res = await fetch('/api/loot', {
          method: 'POST',
          headers: this.authHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify({
            type: this.newSharedEntry.type,
            host: (this.newSharedEntry.host || '').trim(),
            data: this.newSharedEntry.data.trim()
          })
        });
        if (await this.handleFetchError(res, 'Add shared note', { inModal: true })) return;
        this.newSharedEntry = { type: 'finding', host: '', data: '' };
        this.modalSuccess = 'Shared entry added.';
        await this.fetchSharedEntries();
      } catch (e) {
        this.modalError = 'Failed to add shared note.';
      }
    },

    async fetchAuditLog() {
      this.clearModalMessages();
      try {
        const res = await fetch('/api/audit', { headers: this.authHeaders() });
        if (await this.handleFetchError(res, 'Fetch audit log', { inModal: true })) return;
        const data = await res.json();
        this.auditLogList = Array.isArray(data) ? data : [];
      } catch (e) {
        this.modalError = 'Failed to fetch audit log.';
      }
    },

    // ── Auth token rotation ──────────────────────────────────────────────────

    openRotateModal() {
      this.clearModalMessages();
      this.rotateStatus = '';
      document.getElementById('rotate-modal').showModal();
    },

    async rotateAuthToken() {
      this.clearModalMessages();
      this.rotateLoading = true;
      this.rotateStatus = '';
      try {
        const res = await fetch('/api/auth/rotate', {
          method: 'POST',
          headers: this.authHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify({ grace_period: this.rotateGracePeriod || '24h' })
        });
        if (await this.handleFetchError(res, 'Rotate auth token', { inModal: true })) return;
        const data = await res.json();
        this.rotateStatus = 'Token rotated (grace: ' + (data.grace_period || '24h') + ')';
      } catch (e) {
        this.modalError = 'Failed to rotate auth token.';
      } finally {
        this.rotateLoading = false;
      }
    },

    // ── Chained Multi-Hop SOCKS5 ─────────────────────────────────────────────

    openSocksChain() {
      this.clearModalMessages();
      const activeIds = new Set(this.sessions.map(s => s.id));
      this.socksChainIds = this.socksChainIds.filter(id => activeIds.has(id));
      document.getElementById('socks-chain-modal').showModal();
    },

    toggleChainSession(id) {
      const idx = this.socksChainIds.indexOf(id);
      if (idx >= 0) {
        this.socksChainIds = this.socksChainIds.filter(x => x !== id);
      } else {
        this.socksChainIds = this.socksChainIds.concat([id]);
      }
    },

    async startSocksChain() {
      if (this.socksChainIds.length < 2) {
        this.modalError = 'Select at least 2 sessions for a SOCKS5 chain.';
        return;
      }
      this.clearModalMessages();
      this.socksChainLoading = true;
      try {
        const listen = (this.socksChainListen || '127.0.0.1:1090').trim();
        const res = await fetch('/api/sessions/socks5-chain', {
          method: 'POST',
          headers: this.authHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify({ session_ids: this.socksChainIds, listen })
        });
        if (await this.handleFetchError(res, 'Start SOCKS5 chain', { inModal: true })) return;
        const data = await res.json().catch(() => ({}));
        this.modalSuccess = 'Chained SOCKS5 listening on ' + (data.listen || listen) + ' (' + this.socksChainIds.length + ' hops).';
        await this.fetchSessions();
      } catch (e) {
        this.modalError = 'Failed to start chained SOCKS5 proxy.';
      } finally {
        this.socksChainLoading = false;
      }
    },

    // ── HTTP Tunnel Clients ──────────────────────────────────────────────────

    async openTunnelClients() {
      this.clearModalMessages();
      document.getElementById('tunnel-clients-modal').showModal();
      await this.fetchTunnelClients();
    },

    async fetchTunnelClients() {
      try {
        const res = await fetch('/api/tunnel-clients', { headers: this.authHeaders() });
        if (await this.handleFetchError(res, 'Fetch HTTP tunnel clients', { inModal: true })) return;
        const data = await res.json();
        this.tunnelClients = Array.isArray(data) ? data : [];
      } catch (e) {
        this.modalError = 'Failed to load HTTP tunnel clients.';
      }
    },

    async startTunnelClient() {
      const server_url = (this.newTunnelClient.server_url || '').trim();
      const key = (this.newTunnelClient.key || '').trim();
      const socks_addr = (this.newTunnelClient.socks_addr || '127.0.0.1:1080').trim();
      if (!server_url || !key) return;
      this.clearModalMessages();
      this.tunnelClientLoading = true;
      try {
        const res = await fetch('/api/tunnel-clients', {
          method: 'POST',
          headers: this.authHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify({
            server_url,
            key,
            socks_addr,
            secure: !!this.newTunnelClient.secure
          })
        });
        if (await this.handleFetchError(res, 'Start HTTP tunnel client', { inModal: true })) return;
        this.newTunnelClient = { server_url: '', key: '', socks_addr: '127.0.0.1:1080', secure: false };
        this.modalSuccess = 'HTTP tunnel client started on ' + socks_addr + '.';
        await this.fetchTunnelClients();
      } catch (e) {
        this.modalError = 'Failed to start HTTP tunnel client.';
      } finally {
        this.tunnelClientLoading = false;
      }
    },

    async stopTunnelClient(id) {
      if (!id) return;
      this.clearModalMessages();
      try {
        const res = await fetch('/api/tunnel-clients/' + encodeURIComponent(id), {
          method: 'DELETE',
          headers: this.authHeaders()
        });
        if (await this.handleFetchError(res, 'Stop HTTP tunnel client', { inModal: true })) return;
        this.modalSuccess = 'HTTP tunnel client stopped.';
        await this.fetchTunnelClients();
      } catch (e) {
        this.modalError = 'Failed to stop HTTP tunnel client.';
      }
    }
  };
}
