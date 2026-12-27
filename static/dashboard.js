/* MC Scanner dashboard: scan start/stop/resume, live polling, commodity
   filter note. API URLs come from data-* attributes on #scan-form
   (server-rendered with url_for), so no Jinja is needed in this file. */

var scanForm = document.getElementById('scan-form');
var API_STATUS = scanForm ? scanForm.dataset.apiStatus : '';
var API_START = scanForm ? scanForm.dataset.apiStart : '';
var API_RESUME = scanForm ? scanForm.dataset.apiResume : '';
var API_STOP = scanForm ? scanForm.dataset.apiStop : '';
var QUALIFIED_URL = scanForm ? scanForm.dataset.qualifiedUrl : '';

function fmt(s) { s = Math.max(0, Math.floor(s || 0)); return String(Math.floor(s / 60)).padStart(2, '0') + ':' + String(s % 60).padStart(2, '0'); }
function esc(v) { return String(v == null ? '' : v).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;'); }
function pill(status) {
  if (status === 'Qualified') return '<span class="pill green">Qualified</span>';
  if (status === 'Not Found') return '<span class="pill red">Not Found</span>';
  if (status === 'Waiting for SAFER') return '<span class="pill yellow">Waiting for SAFER</span>';
  return '<span class="pill yellow">' + esc(status) + '</span>';
}
async function poll() {
  try {
    var r = await fetch(API_STATUS);
    var ct = r.headers.get('content-type') || '';
    if (r.status === 403 || !ct.includes('application/json')) {
      // Audit fix 7: a 403 page (or a login-page redirect, which is
      // HTML) used to throw inside r.json() and fail silently. Show
      // the message instead, and keep polling.
      showScanMessage('Session expired. Reload the page and try again.');
    } else {
      var d = await r.json();
      document.getElementById('st-checked').textContent = d.current + (d.total ? ' / ' + d.total : '');
      document.getElementById('st-qualified').textContent = d.results_count;
      document.getElementById('st-retrying').textContent = d.retrying || 0;
      document.getElementById('st-notfound').textContent = d.not_found_count;
      document.getElementById('st-elapsed').textContent = fmt(d.elapsed_seconds);
      document.getElementById('st-eta').textContent = d.running ? fmt(d.eta_seconds) : '--:--';
      document.getElementById('st-speed').textContent = d.rate_per_min + '/min';
      var detail = [];
      if (d.census_skipped) detail.push('Census skipped ' + d.census_skipped + ' MCs without a SAFER call');
      if (d.safer_calls) detail.push('SAFER calls so far: ' + d.safer_calls);
      if (d.provisional) detail.push(d.provisional + ' found in Census, waiting for SAFER to confirm');
      if (d.retrying) detail.push(d.retrying + ' waiting to retry' + (d.next_retry_in ? ', next try in ' + d.next_retry_in + ' sec' : ''));
      document.getElementById('scan-detail').textContent = detail.join('. ') + (detail.length ? '.' : '');
      var summaryEl = document.getElementById('scan-summary');
      var notice = d.waiting_message || d.summary;
      if (notice) { summaryEl.textContent = notice; summaryEl.classList.remove('hidden'); }
      else summaryEl.classList.add('hidden');
      var pct = d.total ? Math.round(d.current / d.total * 100) : 0;
      document.getElementById('bar').style.width = pct + '%';
      if (d.status === 'Paused' || d.status === 'Stopped') {
        document.getElementById('progress-text').textContent = d.status + '. Scan MC-' + d.start_mc + ' → MC-' + d.end_mc + ' stopped at ' + d.current + ' checked, ' + d.results_count + ' qualified. It will not start on its own. Press Resume Scan to continue.';
      } else {
        document.getElementById('progress-text').textContent = d.running
          ? pct + '%. Scanning MC-' + d.start_mc + ' → MC-' + d.end_mc + ' (' + d.status + ')'
          : (d.total ? 'Last scan: ' + d.status + '. ' + d.current + ' checked, ' + d.results_count + ' qualified.' : 'Idle. No scan running.');
      }
      document.getElementById('btn-start').disabled = d.running;
      var stopBtn = document.getElementById('btn-stop');
      stopBtn.disabled = !d.running;
      stopBtn.textContent = d.waiting_message ? 'Stop and resume later' : 'Stop';
      document.getElementById('btn-resume').classList.toggle('hidden', !d.can_resume);
      var body = document.getElementById('log-body');
      body.innerHTML = d.recent_log.map(function (x) {
        return '<tr><td>' + esc(x.mc_number) + '</td><td>' + pill(x.status) + '</td><td>' + esc(x.entity) + '</td><td>' + esc(x.power_units) + '</td><td>' + esc(x.cargo) + '</td><td>' + esc(x.checked_at) + '</td><td>' + esc(x.note) + '</td></tr>';
      }).join('');
    }
  } catch (e) {}
  setTimeout(poll, 1500);
}
function showScanMessage(msg) {
  var el = document.getElementById('scan-message');
  el.textContent = msg;
  el.classList.remove('hidden');
}
function hideScanMessage() {
  document.getElementById('scan-message').classList.add('hidden');
}
async function startScan(ev) {
  ev.preventDefault();
  var s = document.getElementById('start_mc').value.trim();
  var e = document.getElementById('end_mc').value.trim();
  if (!s || !e) {
    showScanMessage('Enter the MC numbers first. Type the Start MC and End MC, then press Start Scanning.');
    return false;
  }
  hideScanMessage();
  var fd = new FormData();
  fd.append('csrf_token', csrfToken());
  fd.append('start_mc', s);
  fd.append('end_mc', e);
  var minPu = document.getElementById('min_pu').value.trim();
  var maxPu = document.getElementById('max_pu').value.trim();
  if (minPu) fd.append('min_pu', minPu);
  if (maxPu) fd.append('max_pu', maxPu);
  var commodity = document.getElementById('commodity').value;
  if (commodity) fd.append('commodity', commodity);
  // Audit fix 7: check the response before parsing JSON. A 403 page
  // (or a login redirect) is HTML, and r.json() on it used to throw
  // silently so the button just did nothing.
  var r;
  try {
    r = await fetch(API_START, {method: 'POST', body: fd});
  } catch (e) {
    showScanMessage('Could not start scan. Check your connection and try again.');
    return false;
  }
  if (r.status === 403 || !(r.headers.get('content-type') || '').includes('application/json')) {
    // A 403 from the API carries a JSON error (e.g. the Demo 10,000-MC
    // cap). Show the server's message, not a generic session error.
    // Only fall back to "Session expired" when there is no JSON error.
    var d0 = null;
    try { d0 = await r.clone().json(); } catch (e) {}
    showScanMessage((d0 && d0.error) || 'Session expired. Reload the page and try again.');
    return false;
  }
  var d;
  try { d = await r.json(); } catch (e) { showScanMessage('Could not start scan. Please reload the page and try again.'); return false; }
  if (!d.ok) showScanMessage(d.error || 'Could not start scan.');
  return false;
}
async function resumeScan() {
  var r;
  try {
    r = await fetch(API_RESUME, {method: 'POST', headers: {'X-CSRF-Token': csrfToken()}});
  } catch (e) {
    showScanMessage('Could not resume scan. Check your connection and try again.');
    return;
  }
  if (r.status === 403 || !(r.headers.get('content-type') || '').includes('application/json')) {
    var d0 = null;
    try { d0 = await r.clone().json(); } catch (e) {}
    showScanMessage((d0 && d0.error) || 'Session expired. Reload the page and try again.');
    return;
  }
  var d;
  try { d = await r.json(); } catch (e) { showScanMessage('Could not resume scan. Please reload the page and try again.'); return; }
  if (!d.ok) showScanMessage(d.error || 'Could not resume scan.');
  else showScanMessage('Scan resumed from MC-' + d.resumed_from + '.');
}
async function stopScan() {
  try {
    var r = await fetch(API_STOP, {method: 'POST', headers: {'X-CSRF-Token': csrfToken()}});
    if (r.status === 403) {
      var d = null;
      try { d = await r.clone().json(); } catch (e) {}
      showScanMessage((d && d.error) || 'Session expired. Reload the page and try again.');
    }
  } catch (e) {}
}
function applyCommodity(v) {
  var note = document.getElementById('commodity-note');
  if (!v) { note.classList.add('hidden'); return; }
  note.classList.remove('hidden');
  note.textContent = '';
  note.appendChild(document.createTextNode('Commodity '));
  var b = document.createElement('b'); b.textContent = v; note.appendChild(b);
  note.appendChild(document.createTextNode(' selected. The scan will only qualify carriers that haul '));
  var b2 = document.createElement('b'); b2.textContent = v; note.appendChild(b2);
  note.appendChild(document.createTextNode('. After the scan, open '));
  var a = document.createElement('a');
  a.href = QUALIFIED_URL + '?commodity=' + encodeURIComponent(v);
  a.textContent = 'Qualified Carriers';
  note.appendChild(a);
  note.appendChild(document.createTextNode(' filtered by ' + v + ' to see matching MCs.'));
}

if (scanForm) {
  scanForm.addEventListener('submit', startScan);
  var commoditySel = document.getElementById('commodity');
  if (commoditySel) commoditySel.addEventListener('change', function () { applyCommodity(this.value); });
  var btnResume = document.getElementById('btn-resume');
  if (btnResume) btnResume.addEventListener('click', resumeScan);
  var btnStop = document.getElementById('btn-stop');
  if (btnStop) btnStop.addEventListener('click', stopScan);
  poll();
}
