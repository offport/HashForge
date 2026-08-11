// HashForge — single-tab SPA glue. Vanilla JS, no framework, no build step.
(function () {
  var csrf = document.body.dataset.csrf;

  var SAMPLE = [
    '5f4dcc3b5aa765d61d8327deb882cf99                                              # MD5  -> "password"',
    '098f6bcd4621d373cade4e832627b4f6                                              # MD5  -> "test"',
    '7c6a180b36896a0a8c02787eeafb0e4c                                              # MD5  -> "password1"',
    '$2y$10$N9qo8uLOickgxDdF2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17                    # bcrypt',
    '$1$salt$qJH7.N4xYta3aEG/dfqo/0                                                 # md5crypt -> "hello123"',
    'admin:1001:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::  # NTLM -> empty password',
  ].join('\n');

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
  }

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

  function loadProfile() {
    fetch('/api/profile/').then(function (r) { return r.json(); })
      .then(renderProfile).catch(function () {
        document.getElementById('profileBody').innerHTML = '<div class="err-line">profile unavailable</div>';
      });
  }

  function renderProfile(p) {
    // hashcat status chip
    if (p.hashcat.available) {
      hashcatChip.className = 'chip ok';
      hashcatChip.innerHTML = '<span class="chip-dot"></span>hashcat: ' + esc(p.hashcat.version || 'available');
    } else {
      hashcatChip.className = 'chip off';
      hashcatChip.innerHTML = '<span class="chip-dot"></span>hashcat: not installed';
    }

    var body = document.getElementById('profileBody');
    body.innerHTML = '';
    body.appendChild(row('platform', p.platform));
    body.appendChild(row('cpu', p.cpu.model || '—'));
    body.appendChild(row('cores', p.cpu.physical_cores + ' phys / ' + p.cpu.logical_cores + ' logical'));
    body.appendChild(meterRow('cpu load', p.cpu.load_percent + '%', p.cpu.load_percent));
    body.appendChild(meterRow('memory', gib(p.memory.available_mb) + ' free / ' + gib(p.memory.total_mb), p.memory.used_percent));

    // GPUs
    if (!p.gpu.available) {
      body.appendChild(subLine(p.gpu.reason || 'GPU enumeration needs hashcat'));
    } else if (!p.gpu.gpus.length) {
      body.appendChild(subLine('no GPU compute devices reported'));
    } else {
      p.gpu.gpus.forEach(function (g) {
        var d = document.createElement('div');
        d.className = 'dev-card';
        var name = document.createElement('div');
        name.className = 'dev-name';
        name.textContent = (g.vendor ? g.vendor + ' ' : '') + (g.name || 'GPU');
        d.appendChild(name);
        var meta = [];
        if (g.memory_total_mb) meta.push(gib(g.memory_total_mb) + ' VRAM');
        if (g.processors) meta.push(g.processors + ' CU');
        if (g.clock_mhz) meta.push(g.clock_mhz + ' MHz');
        if (meta.length) { var m = document.createElement('div'); m.className = 'prof-sub'; m.textContent = meta.join(' · '); d.appendChild(m); }
        body.appendChild(d);
      });
    }

    // wordlists
    var wl = document.getElementById('wordlistBody');
    wl.innerHTML = '';
    if (!p.wordlists.length) {
      wl.innerHTML = '<div class="mono-dim">none found — drop lists into data/wordlists/ or set HASHFORGE_WORDLIST_DIRS</div>';
    } else {
      p.wordlists.forEach(function (w) {
        var r = document.createElement('div');
        r.className = 'wl-row';
        var n = document.createElement('span'); n.className = 'wl-name'; n.textContent = w.name;
        var meta = document.createElement('span'); meta.className = 'wl-meta';
        var lines = w.lines === null ? '≥ huge' : w.lines.toLocaleString() + (w.lines_exact ? '' : '≈');
        meta.textContent = lines + ' lines · ' + mb(w.size_bytes);
        r.appendChild(n); r.appendChild(meta);
        wl.appendChild(r);
      });
    }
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

  // init
  updateLineCount();
  loadProfile();
})();
