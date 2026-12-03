// HashForge — single-tab SPA glue. Vanilla JS, no framework, no build step.
(function () {
  var csrf = document.body.dataset.csrf;

  // Guard every request: if the session has lapsed (e.g. logged out in another tab), Django's
  // LoginRequiredMiddleware answers an API call with a 302 to /login/, which fetch() transparently
  // follows and returns login-page HTML. Calling .json() on that HTML is what "crashed" the app.
  // Shadowing fetch (a hoisted function declaration, so all calls below use it) turns that into a
  // clean full-page redirect to the login screen instead.
  var _origFetch = window.fetch.bind(window);
  function fetch(url, opts) {
    return _origFetch(url, opts).then(function (res) {
      try {
        if (res.redirected && new URL(res.url, location.href).pathname.replace(/\/$/, '') === '/login') {
          location.href = '/login/';
          return new Promise(function () {});  // halt this chain; the page is navigating away
        }
      } catch (e) { /* URL parse issues -- fall through and let the caller handle the response */ }
      return res;
    });
  }

  var SAMPLE = [
    '5f4dcc3b5aa765d61d8327deb882cf99                                              # MD5  -> "password"',
    '098f6bcd4621d373cade4e832627b4f6                                              # MD5  -> "test"',
    '7c6a180b36896a0a8c02787eeafb0e4c                                              # MD5  -> "password1"',
    '$2y$10$N9qo8uLOickgxDdF2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17                    # bcrypt',
    '$1$salt$qJH7.N4xYta3aEG/dfqo/0                                                 # md5crypt -> "hello123"',
    'admin:1001:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::  # NTLM -> empty password',
  ].join('\n');

  var LAUNCH_ICON = '<svg class="icon-trail" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" d="M6 3.5 10.5 8 6 12.5"/></svg>';
  function resetLaunchBtn(btn) {
    btn.disabled = false;
    btn.innerHTML = 'Launch attack' + LAUNCH_ICON;
  }

  var input = document.getElementById('hashInput');
  var lineCount = document.getElementById('lineCount');
  var inputErr = document.getElementById('inputErr');
  var inputCard = document.getElementById('inputCard');
  var resultsCard = document.getElementById('resultsCard');
  var resultsBody = document.getElementById('resultsBody');
  var idSummary = document.getElementById('idSummary');

  // ---- input plumbing ----
  function updateLineCount() {
    var n = input.value.split('\n').filter(function (l) {
      var t = l.trim();
      return t && !t.startsWith('#');
    }).length;
    lineCount.textContent = n + ' non-comment line' + (n === 1 ? '' : 's');
  }
  input.addEventListener('input', updateLineCount);

  document.getElementById('loadSample').addEventListener('click', function () {
    input.value = SAMPLE;
    updateLineCount();
    inputErr.textContent = '';
  });
  document.getElementById('clearInput').addEventListener('click', function () {
    input.value = '';
    updateLineCount();
    inputErr.textContent = '';
    resultsCard.style.display = 'none';
  });

  // drag-drop a file into the textarea
  ['dragover', 'dragenter'].forEach(function (evt) {
    inputCard.addEventListener(evt, function (e) {
      if (e.dataTransfer && e.dataTransfer.types.indexOf('Files') !== -1) {
        e.preventDefault();
        inputCard.classList.add('drop-active');
      }
    });
  });
  ['dragleave', 'drop'].forEach(function (evt) {
    inputCard.addEventListener(evt, function (e) {
      if (evt === 'dragleave' && inputCard.contains(e.relatedTarget)) return;
      inputCard.classList.remove('drop-active');
    });
  });
  inputCard.addEventListener('drop', function (e) {
    if (!e.dataTransfer || !e.dataTransfer.files.length) return;
    e.preventDefault();
    var reader = new FileReader();
    reader.onload = function () { input.value = reader.result; updateLineCount(); };
    reader.readAsText(e.dataTransfer.files[0]);
  });

  // ---- identify ----
  document.getElementById('identifyBtn').addEventListener('click', identify);

  function identify() {
    inputErr.textContent = '';
    var text = input.value;
    if (!text.trim()) { inputErr.textContent = 'nothing to identify'; return; }
    fetch('/api/identify/', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRFToken': csrf },
      body: JSON.stringify({ text: text }),
    }).then(function (r) {
      return r.json().then(function (body) {
        if (!r.ok) throw new Error(body.error || ('request failed (' + r.status + ')'));
        return body;
      });
    }).then(renderResults).catch(function (e) { inputErr.textContent = e.message; });
  }

  function renderResults(data) {
    idSummary.textContent = data.summary;
    resultsBody.innerHTML = '';
    data.records.forEach(function (rec, i) {
      var top = rec.candidates[0] || null;
      var tr = document.createElement('tr');
      if (rec.malformed) tr.className = 'row-malformed';

      tr.appendChild(cell(String(i + 1), 'mono-dim'));
      tr.appendChild(cell(rec.username || '—', rec.username ? 'cell-user' : 'mono-dim'));

      var hashTd = cell(rec.value, 'cell-hash');
      if (rec.note) {
        var note = document.createElement('div');
        note.className = 'row-note';
        note.textContent = rec.note;
        hashTd.appendChild(note);
      }
      tr.appendChild(hashTd);

      if (rec.malformed || !top) {
        var td = document.createElement('td');
        td.colSpan = 3;
        td.innerHTML = '<span class="badge-unrec">unrecognised — no candidate</span>';
        tr.appendChild(td);
      } else {
        var topTd = document.createElement('td');
        topTd.className = 'cell-top';
        topTd.textContent = top.name;
        var conf = document.createElement('span');
        conf.className = 'conf';
        conf.textContent = pct(top.confidence);
        topTd.appendChild(conf);
        tr.appendChild(topTd);

        tr.appendChild(cell(top.hashcat_mode === null ? '—' : String(top.hashcat_mode), 'cell-mode'));

        var altTd = document.createElement('td');
        altTd.className = 'alts';
        rec.candidates.slice(1).forEach(function (c) {
          var span = document.createElement('span');
          span.className = 'alt';
          span.textContent = c.name + (c.hashcat_mode !== null ? ' (-m ' + c.hashcat_mode + ')' : '');
          altTd.appendChild(span);
        });
        if (rec.candidates.length <= 1) altTd.textContent = '—';
        tr.appendChild(altTd);
      }
      resultsBody.appendChild(tr);
    });
    resultsCard.style.display = '';
    setupPlan(data);
  }

  // ---- attack plan ----
  var lastModes = [];        // distinct hashcat modes from the last identification
  var selectedStrategy = null;
  var lastPlanMode = null;
  var lastCrackData = null;  // full identification result, to pull hash values by mode

  function setupPlan(data) {
    lastCrackData = data;
    // distinct hashcat modes among the top candidates, with a count of how many hashes each covers
    var seen = {};      // mode -> {mode, name, count}
    var order = [];     // preserve first-seen order
    data.records.forEach(function (rec) {
      var top = rec.candidates[0];
      if (!top || top.hashcat_mode === null) return;
      if (!seen[top.hashcat_mode]) { seen[top.hashcat_mode] = { mode: top.hashcat_mode, name: top.name, count: 0 }; order.push(top.hashcat_mode); }
      seen[top.hashcat_mode].count++;
    });
    var modes = order.map(function (k) { return seen[k]; });
    lastModes = order.slice();
    var sel = document.getElementById('planMode');
    sel.innerHTML = '';
    modes.forEach(function (m) {
      var o = document.createElement('option');
      o.value = m.mode;
      o.textContent = '-m ' + m.mode + ' · ' + m.name + ' (' + m.count + ' hash' + (m.count === 1 ? '' : 'es') + ')';
      sel.appendChild(o);
    });
    populateWordlistSelect();
    document.getElementById('planCard').style.display = modes.length ? '' : 'none';
    document.getElementById('strategyGrid').innerHTML = '';
    document.getElementById('planLaunch').style.display = 'none';
    document.getElementById('planNotes').innerHTML = '';
    document.getElementById('crackPanel').innerHTML = '';
    document.getElementById('crackStepLabel').style.display = 'none';
  }

  function populateWordlistSelect() {
    var sel = document.getElementById('planWordlist');
    if (!sel) return;
    var prev = sel.value;
    sel.innerHTML = '';
    var lists = (lastProfile && lastProfile.wordlists) || [];
    if (!lists.length) {
      var o = document.createElement('option'); o.value = ''; o.textContent = '(no wordlist on disk)';
      sel.appendChild(o);
      return;
    }
    lists.forEach(function (w) {
      var o = document.createElement('option');
      o.value = w.lines || 0;
      o.dataset.name = w.name;
      o.textContent = w.name + (w.lines != null ? ' (' + w.lines.toLocaleString() + ')' : '');
      sel.appendChild(o);
    });
    if (prev) sel.value = prev;
  }

  document.getElementById('buildPlan').addEventListener('click', buildPlan);

  var buildBtn = document.getElementById('buildPlan');

  function buildPlan() {
    var mode = parseInt(document.getElementById('planMode').value, 10);
    var wlSel = document.getElementById('planWordlist');
    var wordlistLines = parseInt(wlSel.value, 10) || null;
    lastPlanMode = mode;
    document.getElementById('planLaunch').style.display = 'none';

    // Benchmarking has no incremental progress (hashcat returns one number at the end), so show an
    // indeterminate bar + live elapsed timer instead of a fake percentage. It's a one-time cost per
    // mode — the result is cached, so re-planning the same mode is instant.
    var grid = document.getElementById('strategyGrid');
    grid.innerHTML = '';
    var wrap = document.createElement('div'); wrap.className = 'bench-wait';
    var label = document.createElement('div'); label.className = 'mono-dim';
    var bar = document.createElement('div'); bar.className = 'indeterminate'; bar.appendChild(document.createElement('span'));
    wrap.appendChild(label); wrap.appendChild(bar); grid.appendChild(wrap);
    var t0 = Date.now();
    label.textContent = 'benchmarking -m ' + mode + ' on this hardware… 0s';
    var ticker = setInterval(function () {
      label.textContent = 'benchmarking -m ' + mode + ' on this hardware… ' + Math.round((Date.now() - t0) / 1000) + 's (one-time per mode)';
    }, 500);
    buildBtn.disabled = true;

    function done() { clearInterval(ticker); buildBtn.disabled = false; }

    fetch('/api/plan/', {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRFToken': csrf },
      body: JSON.stringify({ mode: mode, wordlist_lines: wordlistLines }),
    }).then(function (r) { return r.json(); }).then(function (p) { done(); renderPlan(p); })
      .catch(function () { done(); grid.innerHTML = '<div class="err-line">plan failed</div>'; });
  }

  function renderPlan(p) {
    var notes = document.getElementById('planNotes');
    notes.innerHTML = '';
    (p.notes || []).forEach(function (n) {
      var d = document.createElement('div'); d.className = 'plan-note'; d.textContent = n; notes.appendChild(d);
    });
    if (p.speed_hs) {
      var s = document.createElement('div'); s.className = 'plan-speed mono-dim';
      s.textContent = 'benchmark: ' + fmtHs(p.speed_hs) + ' for -m ' + p.mode;
      notes.appendChild(s);
    }

    var grid = document.getElementById('strategyGrid');
    grid.innerHTML = '';
    selectedStrategy = null;
    p.strategies.forEach(function (st) {
      var card = document.createElement('div');
      card.className = 'strategy-card' + (st.available ? '' : ' disabled') + (' via-' + st.viability);
      card.dataset.id = st.id;
      var h = document.createElement('div'); h.className = 'strategy-name'; h.textContent = st.name;
      var d = document.createElement('div'); d.className = 'strategy-detail'; d.textContent = st.detail;
      var e = document.createElement('div'); e.className = 'strategy-eta';
      e.textContent = 'ETA ' + st.eta;
      card.appendChild(h); card.appendChild(d); card.appendChild(e);
      if (st.available) {
        card.addEventListener('click', function () { selectStrategy(st, card); });
      }
      grid.appendChild(card);
    });

    // preselect the recommended strategy if it's available
    var rec = p.strategies.filter(function (s) { return s.id === p.recommended && s.available; })[0];
    if (rec) {
      var recCard = grid.querySelector('.strategy-card[data-id="' + rec.id + '"]');
      selectStrategy(rec, recCard);
    }
  }

  function selectStrategy(st, card) {
    selectedStrategy = st;
    document.querySelectorAll('.strategy-card').forEach(function (c) { c.classList.remove('selected'); });
    if (card) card.classList.add('selected');
    document.getElementById('planLaunch').style.display = '';
  }

  // ---- launch attack (live crack) ----
  document.getElementById('launchAttack').addEventListener('click', launchAttack);

  function launchAttack() {
    if (!selectedStrategy || lastPlanMode === null || !lastCrackData) return;
    // hash values whose top candidate is the chosen mode
    var hashes = lastCrackData.records
      .filter(function (r) { return r.candidates[0] && r.candidates[0].hashcat_mode === lastPlanMode; })
      .map(function (r) { return r.value; });
    var wlSel = document.getElementById('planWordlist');
    var wlName = wlSel.options[wlSel.selectedIndex] ? wlSel.options[wlSel.selectedIndex].dataset.name : '';

    document.getElementById('crackStepLabel').style.display = '';
    var panel = document.getElementById('crackPanel');
    panel.innerHTML = '';
    var bar = document.createElement('div'); bar.className = 'crack-progress'; var fill = document.createElement('span'); bar.appendChild(fill);
    var stat = document.createElement('div'); stat.className = 'crack-stat mono-dim'; stat.textContent = 'starting hashcat…';
    var results = document.createElement('div'); results.className = 'crack-results';
    panel.appendChild(bar); panel.appendChild(stat); panel.appendChild(results);

    var launchBtn = document.getElementById('launchAttack');
    launchBtn.disabled = true; launchBtn.textContent = 'running…';

    fetch('/api/crack/', {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRFToken': csrf },
      body: JSON.stringify({ mode: lastPlanMode, strategy: selectedStrategy.id, wordlist: wlName, hashes: hashes }),
    }).then(function (r) {
      return r.json().then(function (b) { if (!r.ok) throw new Error(b.error || 'failed'); return b; });
    }).then(function (b) {
      pollCrack(b.job_id, fill, stat, results, launchBtn);
    }).catch(function (e) {
      stat.className = 'err-line'; stat.textContent = e.message;
      resetLaunchBtn(launchBtn);
    });
  }

  function pollCrack(jobId, fill, stat, results, launchBtn) {
    var timer = setInterval(function () {
      fetch('/api/crack/status/?job=' + encodeURIComponent(jobId)).then(function (r) { return r.json(); })
        .then(function (s) {
          if (s.status === 'error') {
            clearInterval(timer); stat.className = 'err-line'; stat.textContent = 'crack failed: ' + s.error;
            resetLaunchBtn(launchBtn); return;
          }
          fill.style.width = (s.progress || 0) + '%';
          stat.textContent = 'running · ' + (s.progress || 0).toFixed(1) + '% · '
            + fmtHs(s.speed_hs || 0) + ' · recovered ' + (s.recovered || 0) + '/' + s.total;
          if (s.status === 'done') {
            clearInterval(timer);
            fill.style.width = '100%';
            var n = s.cracked.length, pctv = s.total ? Math.round(n / s.total * 100) : 0;
            stat.className = 'crack-stat';
            stat.textContent = '✓ done · recovered ' + n + '/' + s.total + ' (' + pctv + '%) · took ' + fmtDuration(s.elapsed_seconds);
            renderCracked(results, s);
            resetLaunchBtn(launchBtn);
          }
        }).catch(function () { clearInterval(timer); stat.className = 'err-line'; stat.textContent = 'lost the job'; });
    }, 600);
  }

  function fmtDuration(secs) {
    secs = secs || 0;
    if (secs < 1) return '<1s';
    if (secs < 60) return secs.toFixed(1) + 's';
    var m = Math.floor(secs / 60), s = Math.round(secs % 60);
    if (m < 60) return m + 'm ' + s + 's';
    var h = Math.floor(m / 60); m = m % 60;
    return h + 'h ' + m + 'm';
  }

  var STRENGTH_CLASS = { weak: 'st-weak', medium: 'st-medium', strong: 'st-strong' };

  function renderCracked(container, s) {
    container.innerHTML = '';
    if (!s.cracked.length) {
      container.innerHTML = '<div class="mono-dim">nothing recovered with this strategy — try the next one up.</div>';
      return;
    }
    var table = document.createElement('table'); table.className = 'fx-table crack-table';
    table.innerHTML = '<thead><tr><th>hash</th><th>plaintext</th><th>strength</th></tr></thead>';
    var tb = document.createElement('tbody');
    s.cracked.forEach(function (c) {
      var tr = document.createElement('tr');
      var h = document.createElement('td'); h.className = 'cell-hash'; h.textContent = c.hash.slice(0, 24) + (c.hash.length > 24 ? '…' : '');
      var p = document.createElement('td'); p.className = 'cell-plain'; p.textContent = c.plain === '' ? '(empty password)' : c.plain;
      var st = document.createElement('td'); var badge = document.createElement('span');
      badge.className = 'strength ' + (STRENGTH_CLASS[c.strength] || ''); badge.textContent = c.strength;
      st.appendChild(badge);
      tr.appendChild(h); tr.appendChild(p); tr.appendChild(st);
      tb.appendChild(tr);
    });
    table.appendChild(tb);
    container.appendChild(table);

    var actions = document.createElement('div');
    actions.style.cssText = 'margin-top:12px; display:flex; gap:8px; flex-wrap:wrap;';
    var dl = document.createElement('button');
    dl.className = 'btn btn-accent btn-sm'; dl.textContent = '↓ download PDF report';
    dl.addEventListener('click', function () { downloadReport(s, dl); });
    var csv = document.createElement('button');
    csv.className = 'btn btn-ghost btn-sm'; csv.textContent = '↓ download CSV';
    csv.addEventListener('click', function () { downloadCsv(s, csv); });
    actions.appendChild(dl); actions.appendChild(csv);
    container.appendChild(actions);
  }

  // assemble findings from identification (type, account) + crack results (plain, strength),
  // including hashes that stayed uncracked
  function assembleFindings(s) {
    var crackedBy = {};
    s.cracked.forEach(function (c) { crackedBy[c.hash] = c; });
    return lastCrackData.records
      .filter(function (r) { return r.candidates[0] && r.candidates[0].hashcat_mode === lastPlanMode; })
      .map(function (r) {
        var c = crackedBy[r.value];
        return {
          hash: r.value,
          type: r.candidates[0].name,
          username: r.username || '',
          plain: c ? c.plain : null,
          strength: c ? c.strength : 'uncracked',
        };
      });
  }

  function saveBlob(blob, filename) {
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a'); a.href = url; a.download = filename;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  function downloadReport(s, btn) {
    var label = btn.textContent;
    btn.disabled = true; btn.textContent = 'rendering…';
    fetch('/api/report/', {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRFToken': csrf },
      body: JSON.stringify({ title: 'Password Assessment', strategy: s.strategy, findings: assembleFindings(s), elapsed_seconds: s.elapsed_seconds }),
    }).then(function (r) {
      if (!r.ok) return r.json().then(function (b) { throw new Error(b.error || 'failed'); });
      return r.blob();
    }).then(function (blob) {
      saveBlob(blob, 'hashforge-report.pdf');
      btn.disabled = false; btn.textContent = label;
    }).catch(function (e) {
      btn.disabled = false; btn.textContent = label;
      alert('report failed: ' + e.message);
    });
  }

  function downloadCsv(s, btn) {
    var label = btn.textContent;
    btn.disabled = true; btn.textContent = 'exporting…';
    fetch('/api/report/csv/', {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRFToken': csrf },
      body: JSON.stringify({ findings: assembleFindings(s) }),
    }).then(function (r) {
      if (!r.ok) return r.json().then(function (b) { throw new Error(b.error || 'failed'); });
      return r.blob();
    }).then(function (blob) {
      saveBlob(blob, 'hashforge-findings.csv');
      btn.disabled = false; btn.textContent = label;
    }).catch(function (e) {
      btn.disabled = false; btn.textContent = label;
      alert('CSV export failed: ' + e.message);
    });
  }

  function fmtHs(hs) {
    if (hs >= 1e12) return (hs / 1e12).toFixed(1) + ' TH/s';
    if (hs >= 1e9) return (hs / 1e9).toFixed(1) + ' GH/s';
    if (hs >= 1e6) return (hs / 1e6).toFixed(1) + ' MH/s';
    if (hs >= 1e3) return (hs / 1e3).toFixed(1) + ' kH/s';
    return Math.round(hs) + ' H/s';
  }

  // ---- benchmark panel ----
  var BENCH_NAMES = { 0: 'MD5', 100: 'SHA-1', 1000: 'NTLM', 1400: 'SHA-256', 1700: 'SHA-512', 3200: 'bcrypt', 1800: 'sha512crypt', 500: 'md5crypt', 22000: 'WPA' };
  var runBenchBtn = document.getElementById('runBenchmark');
  runBenchBtn.addEventListener('click', runBenchmark);

  function runBenchmark() {
    // Benchmark one mode per request so the bar can fill as each finishes (a single call would
    // block opaquely for the whole set). Each mode is cached server-side after its first run.
    var modes = lastModes.length ? lastModes : [0, 100, 1000, 1400, 3200]; // MD5, SHA1, NTLM, SHA256, bcrypt
    var body = document.getElementById('benchBody');
    body.innerHTML = '';
    var label = document.createElement('div'); label.className = 'mono-dim';
    var bar = document.createElement('div'); bar.className = 'benchbar'; var fill = document.createElement('span'); bar.appendChild(fill);
    var out = document.createElement('div'); out.className = 'profile'; out.style.marginTop = '10px';
    body.appendChild(label); body.appendChild(bar); body.appendChild(out);
    runBenchBtn.disabled = true;

    var i = 0, unavailable = false;
    function next() {
      if (i >= modes.length || unavailable) {
        fill.style.width = '100%';
        label.className = 'mono-dim';
        label.textContent = unavailable ? '' : 'done · ' + modes.length + ' mode' + (modes.length === 1 ? '' : 's') + ' benchmarked';
        runBenchBtn.disabled = false;
        return;
      }
      var mode = modes[i];
      var name = BENCH_NAMES[mode] || ('-m ' + mode);
      label.textContent = 'benchmarking ' + name + ' (-m ' + mode + ') · ' + (i + 1) + '/' + modes.length + '…';
      fetch('/api/benchmark/', {
        method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRFToken': csrf },
        body: JSON.stringify({ modes: [mode] }),
      }).then(function (r) { return r.json(); }).then(function (res) {
        if (!res.available) { unavailable = true; label.className = 'prof-sub'; label.textContent = res.reason || 'hashcat not available'; }
        else { var hs = res.speeds[mode]; out.appendChild(row(name, hs ? fmtHs(hs) : 'n/a')); }
        i++;
        fill.style.width = Math.round(i / modes.length * 100) + '%';
        next();
      }).catch(function () {
        label.className = 'err-line'; label.textContent = 'benchmark failed at ' + name; runBenchBtn.disabled = false;
      });
    }
    next();
  }

  // ---- bring your own wordlist ----
  document.getElementById('wlUpload').addEventListener('change', function (e) {
    var file = e.target.files[0];
    e.target.value = '';
    if (!file) return;
    var status = document.getElementById('uploadStatus');
    status.className = 'status-line'; status.textContent = 'uploading ' + file.name + '…';
    var fd = new FormData(); fd.append('file', file);
    fetch('/api/wordlists/upload/', { method: 'POST', headers: { 'X-CSRFToken': csrf }, body: fd })
      .then(function (r) { return r.json().then(function (b) { if (!r.ok) throw new Error(b.error || 'failed'); return b; }); })
      .then(function (b) {
        status.textContent = '✓ added ' + b.name + ' (' + fmtBytes(b.size) + ')';
        loadProfile();  // re-scan on-disk lists (updates the plan wordlist selector too)
      }).catch(function (err) { status.className = 'err-line'; status.textContent = err.message; });
  });

  function cell(text, cls) {
    var td = document.createElement('td');
    if (cls) td.className = cls;
    td.textContent = text;
    return td;
  }
  function pct(x) { return Math.round(x * 100) + '%'; }

  // ---- machine profile ----
  var hashcatChip = document.getElementById('hashcatChip');
  document.getElementById('refreshProfile').addEventListener('click', loadProfile);

  var lastProfile = null;

  function loadProfile() {
    fetch('/api/profile/').then(function (r) { return r.json(); })
      .then(renderProfile).catch(function () {
        document.getElementById('machineBody').innerHTML = '<div class="err-line">profile unavailable</div>';
      });
  }

  function renderProfile(p) {
    lastProfile = p;

    // ---- This machine ----
    var m = document.getElementById('machineBody');
    m.innerHTML = '';
    m.appendChild(row('platform', p.platform));
    m.appendChild(row('cpu', p.cpu.model || '—'));
    m.appendChild(row('cores', p.cpu.physical_cores + ' phys / ' + p.cpu.logical_cores + ' logical'));
    if (!p.gpu.available) {
      m.appendChild(subLine(p.gpu.reason || 'GPU enumeration needs hashcat'));
    } else if (p.gpu.pending) {
      m.appendChild(subLine('detecting compute devices… (first load, ~30s)'));
      // background enumeration is still running -- re-poll the profile until the GPU appears
      setTimeout(loadProfile, 4000);
    } else if (!p.gpu.gpus.length) {
      m.appendChild(subLine('no GPU compute devices reported'));
    } else {
      p.gpu.gpus.forEach(function (g) {
        var d = document.createElement('div'); d.className = 'dev-card';
        var name = document.createElement('div'); name.className = 'dev-name';
        name.textContent = (g.vendor ? g.vendor + ' ' : '') + (g.name || 'GPU');
        d.appendChild(name);
        var meta = [];
        if (g.memory_total_mb) meta.push(gib(g.memory_total_mb) + ' VRAM');
        if (g.processors) meta.push(g.processors + ' CU');
        if (g.clock_mhz) meta.push(g.clock_mhz + ' MHz');
        if (meta.length) { var mm = document.createElement('div'); mm.className = 'prof-sub'; mm.textContent = meta.join(' · '); d.appendChild(mm); }
        m.appendChild(d);
      });
    }

    // ---- Load ----
    var load = document.getElementById('loadBody');
    load.innerHTML = '';
    load.appendChild(meterRow('cpu load', p.cpu.load_percent + '%', p.cpu.load_percent));
    load.appendChild(meterRow('memory', gib(p.memory.available_mb) + ' free / ' + gib(p.memory.total_mb), p.memory.used_percent));

    // ---- Wordlists on disk ----
    var wl = document.getElementById('wordlistBody');
    wl.innerHTML = '';
    if (!p.wordlists.length) {
      wl.innerHTML = '<div class="mono-dim">none — upload one, or download from the catalog below</div>';
    } else {
      p.wordlists.forEach(function (w) {
        var r = document.createElement('div'); r.className = 'wl-row';
        var n = document.createElement('span'); n.className = 'wl-name'; n.textContent = w.name;
        var meta = document.createElement('span'); meta.className = 'wl-meta';
        var lines = w.lines === null ? '≥ huge' : w.lines.toLocaleString() + (w.lines_exact ? '' : '≈');
        meta.textContent = lines + ' lines · ' + mb(w.size_bytes);
        r.appendChild(n); r.appendChild(meta);
        wl.appendChild(r);
      });
    }
    populateWordlistSelect();
  }

  function row(k, v) {
    var d = document.createElement('div'); d.className = 'prof-row';
    var kk = document.createElement('span'); kk.className = 'prof-k'; kk.textContent = k;
    var vv = document.createElement('span'); vv.className = 'prof-v'; vv.textContent = v;
    d.appendChild(kk); d.appendChild(vv); return d;
  }
  function meterRow(k, v, pctVal) {
    var wrap = document.createElement('div');
    wrap.appendChild(row(k, v));
    var m = document.createElement('div'); m.className = 'meter';
    var s = document.createElement('span'); s.style.width = Math.min(100, Math.max(0, pctVal)) + '%';
    m.appendChild(s); wrap.appendChild(m); return wrap;
  }
  function subLine(t) { var d = document.createElement('div'); d.className = 'prof-sub'; d.textContent = t; return d; }
  function gib(mb) { return mb >= 1024 ? (mb / 1024).toFixed(1) + ' GB' : mb + ' MB'; }
  function mb(bytes) { return bytes >= 1048576 ? (bytes / 1048576).toFixed(1) + ' MB' : (bytes / 1024).toFixed(0) + ' KB'; }
  function esc(s) { var d = document.createElement('div'); d.textContent = s; return d.innerHTML; }

  // ---- hashcat status + install guidance ----
  var installCard = document.getElementById('installCard');
  document.getElementById('recheckHashcat').addEventListener('click', function () {
    hashcatChip.className = 'chip';
    hashcatChip.innerHTML = '<span class="chip-dot"></span>hashcat: re-checking…';
    loadHashcat();
    loadProfile();  // GPU list depends on hashcat too
  });

  function loadHashcat() {
    fetch('/api/hashcat/').then(function (r) { return r.json(); })
      .then(renderHashcat).catch(function () {
        hashcatChip.className = 'chip off';
        hashcatChip.innerHTML = '<span class="chip-dot"></span>hashcat: check failed';
      });
  }

  function renderHashcat(s) {
    if (s.available) {
      hashcatChip.className = 'chip ok';
      hashcatChip.innerHTML = '<span class="chip-dot"></span>hashcat: ' + esc(s.version || 'available');
      installCard.style.display = 'none';
      return;
    }
    hashcatChip.className = 'chip off';
    hashcatChip.innerHTML = '<span class="chip-dot"></span>hashcat: not installed';

    // populate + show the install panel for the detected OS
    var os = s.install.detected_os;
    var opt = s.install.options[os] || s.install.options.linux;
    document.getElementById('installOsLabel').textContent = opt.label;
    document.getElementById('hashcatDocs').href = s.docs_url;

    var steps = document.getElementById('installSteps');
    steps.innerHTML = '';
    opt.steps.forEach(function (step, i) {
      var wrap = document.createElement('div');
      wrap.className = 'install-step';
      var note = document.createElement('div');
      note.className = 'install-note';
      note.textContent = (i + 1) + '. ' + step.note;
      var row = document.createElement('div');
      row.className = 'install-cmd-row';
      var code = document.createElement('code');
      code.className = 'install-cmd';
      code.textContent = step.cmd;
      var copy = document.createElement('button');
      copy.className = 'btn btn-ghost btn-sm';
      copy.textContent = 'copy';
      copy.addEventListener('click', function () {
        navigator.clipboard.writeText(step.cmd).then(function () {
          copy.textContent = 'copied';
          setTimeout(function () { copy.textContent = 'copy'; }, 1200);
        });
      });
      row.appendChild(code);
      row.appendChild(copy);
      wrap.appendChild(note);
      wrap.appendChild(row);
      steps.appendChild(wrap);
    });
    installCard.style.display = '';
  }

  // ---- downloadable wordlist catalog ----
  document.getElementById('refreshCatalog').addEventListener('click', loadCatalog);

  function loadCatalog() {
    fetch('/api/wordlists/catalog/').then(function (r) { return r.json(); })
      .then(renderCatalog).catch(function () {
        document.getElementById('catalogBody').innerHTML = '<div class="err-line">catalog unavailable</div>';
      });
  }

  function renderCatalog(data) {
    var body = document.getElementById('catalogBody');
    body.innerHTML = '';
    data.entries.forEach(function (e) {
      var row = document.createElement('div');
      row.className = 'cat-row';

      var head = document.createElement('div');
      head.className = 'cat-head';
      var name = document.createElement('span'); name.className = 'cat-name'; name.textContent = e.name;
      var size = document.createElement('span'); size.className = 'cat-size'; size.textContent = fmtBytes(e.size);
      head.appendChild(name); head.appendChild(size);

      var meta = document.createElement('div'); meta.className = 'cat-meta';
      meta.textContent = e.description;

      var srcRow = document.createElement('div'); srcRow.className = 'cat-src';
      var link = document.createElement('a');
      link.href = e.repo_url; link.target = '_blank'; link.rel = 'noopener';
      link.className = 'cat-link'; link.textContent = e.repo;
      srcRow.appendChild(link);

      var action = document.createElement('div'); action.className = 'cat-action';
      if (e.downloaded) {
        var done = document.createElement('span'); done.className = 'cat-done'; done.textContent = '✓ on disk';
        action.appendChild(done);
      } else {
        var btn = document.createElement('button'); btn.className = 'btn btn-accent btn-sm'; btn.textContent = 'load';
        btn.addEventListener('click', function () { startDownload(e, row, btn); });
        action.appendChild(btn);
      }
      srcRow.appendChild(action);

      row.appendChild(head); row.appendChild(meta); row.appendChild(srcRow);
      body.appendChild(row);
    });
  }

  function startDownload(entry, row, btn) {
    btn.disabled = true; btn.textContent = 'starting…';
    // progress bar
    var bar = document.createElement('div'); bar.className = 'cat-progress';
    var fill = document.createElement('span'); bar.appendChild(fill);
    var stat = document.createElement('div'); stat.className = 'cat-progress-stat mono-dim'; stat.textContent = 'connecting…';
    row.appendChild(bar); row.appendChild(stat);

    fetch('/api/wordlists/download/', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-CSRFToken': csrf },
      body: JSON.stringify({ id: entry.id }),
    }).then(function (r) {
      return r.json().then(function (b) { if (!r.ok) throw new Error(b.error || 'failed'); return b; });
    }).then(function (b) {
      pollProgress(b.job_id, fill, stat, btn);
    }).catch(function (e) {
      stat.className = 'err-line'; stat.textContent = e.message; btn.disabled = false; btn.textContent = 'load';
    });
  }

  function pollProgress(jobId, fill, stat, btn) {
    var timer = setInterval(function () {
      fetch('/api/wordlists/progress/?job=' + encodeURIComponent(jobId)).then(function (r) { return r.json(); })
        .then(function (p) {
          if (p.status === 'error') {
            clearInterval(timer);
            stat.className = 'err-line'; stat.textContent = 'download failed: ' + p.error;
            btn.disabled = false; btn.textContent = 'retry';
            return;
          }
          var pct = p.total > 0 ? Math.min(100, Math.round(p.downloaded / p.total * 100)) : 0;
          fill.style.width = pct + '%';
          stat.textContent = fmtBytes(p.downloaded) + (p.total ? ' / ' + fmtBytes(p.total) + ' · ' + pct + '%' : '');
          if (p.status === 'done') {
            clearInterval(timer);
            fill.style.width = '100%';
            stat.textContent = '✓ downloaded ' + fmtBytes(p.total);
            loadCatalog();   // mark as on-disk
            loadProfile();   // refresh the on-disk wordlist list
          }
        }).catch(function () { clearInterval(timer); stat.className = 'err-line'; stat.textContent = 'lost progress'; });
    }, 400);
  }

  function fmtBytes(n) {
    if (!n) return '—';
    if (n >= 1073741824) return (n / 1073741824).toFixed(1) + ' GB';
    if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';
    if (n >= 1024) return (n / 1024).toFixed(0) + ' KB';
    return n + ' B';
  }

  // init
  updateLineCount();
  loadHashcat();
  loadProfile();
  loadCatalog();
})();
