'use strict';

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const state = { files: [], objectUrls: new Map(), previewStatus: new Map(), preparing: false, job: null, polling: null, pollController: null, selectedInputId: null, busy: false, engineAvailable: false, healthReady: false, maxBytes: 64 * 1024 * 1024, maxFiles: 32, activeTab: 'overview', startedAt: null, history: [], viewEpoch: 0, historyRequest: 0, historyRefresh: 0, uploadXhr: null, uploadToken: null, cancelPending: false, phase: 'idle', elapsedTimer: null, pollFailures: 0 };
const terminalStates = new Set(['completed', 'failed', 'cancelled']);

function node(tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined) element.textContent = String(text);
  return element;
}
function formatBytes(bytes) {
  if (!Number.isFinite(Number(bytes))) return '—';
  const value = Number(bytes);
  if (value < 1024) return `${value} B`;
  const unit = value < 1024 * 1024 ? 'KB' : 'MB';
  return `${(value / (unit === 'KB' ? 1024 : 1024 * 1024)).toFixed(1)} ${unit}`;
}
function basename(path) { return String(path || '').replace(/\\/g, '/').split('/').pop(); }
function downloadUrl(url) { return url + (url.includes('?') ? '&' : '?') + 'download=1'; }
function showError(message) { const box = $('#global-error'); box.textContent = message; box.hidden = !message; }
function toast(message) {
  const element = $('#toast'); element.textContent = message; element.hidden = false;
  clearTimeout(toast.timer); toast.timer = setTimeout(() => { element.hidden = true; }, 2400);
}
async function copyText(value, label = 'Copied') {
  try { await navigator.clipboard.writeText(value); toast(label); }
  catch (_) { toast('Clipboard unavailable. Select the text to copy it.'); }
}
async function request(url, options = {}) {
  const response = await fetch(url, { cache: 'no-store', ...options });
  let body;
  try { body = await response.json(); } catch (_) { throw new Error(`The server returned an unreadable response (${response.status}).`); }
  if (!response.ok) { const error = new Error(body.error || body.message || `Request failed (${response.status}).`); error.status = response.status; throw error; }
  return body;
}

function normalizePath(value) { return String(value || '').replace(/\\/g, '/').replace(/\/$/, ''); }
function pathsMatch(first, second) {
  const a = normalizePath(first); const b = normalizePath(second);
  return Boolean(a && b && (a === b || a.endsWith('/' + b) || b.endsWith('/' + a)));
}
function reportForRecord(job, record) {
  if (!record) return null;
  const files = job?.report?.files || [];
  return files.find(file => file.input_id != null && String(file.input_id) === String(record.input_id || record.id))
    || files.find(file => pathsMatch(file.path, record.path || record.upload?.path)) || null;
}
function buildInputRecords(job) {
  if (!job) return [];
  const records = (job.uploads || []).map((upload, index) => {
    const id = String(upload.input_id ?? upload.path ?? `input-${index}`);
    const record = { id, input_id: upload.input_id != null ? String(upload.input_id) : null, name: upload.name || upload.stored_name || basename(upload.path), path: upload.path, upload, report: null, status: upload.status || 'queued', error: upload.error || null };
    record.report = reportForRecord(job, record);
    if (!upload.status) record.status = record.report ? record.report.deep_analysis?.status === 'failed' ? 'failed' : 'completed' : terminalStates.has(job.status) ? job.status === 'cancelled' ? 'cancelled' : 'failed' : String(job.progress?.current_file_id) === id ? 'running' : 'queued';
    const error = (job.report?.errors || []).find(item => pathsMatch(item.path, record.report?.path || record.path));
    if (error) record.error = error.error;
    return record;
  });
  for (const [index, file] of (job.report?.files || []).entries()) {
    if (records.some(record => record.report === file)) continue;
    records.push({ id: String(file.input_id ?? file.path ?? `report-${index}`), input_id: file.input_id != null ? String(file.input_id) : null, name: basename(file.path), path: file.path, upload: null, report: file, status: file.deep_analysis?.status === 'failed' ? 'failed' : 'completed', error: file.deep_analysis?.error || null });
  }
  return records;
}
function reconcileSelectedInput(records, selectedId) {
  return records.some(record => record.id === selectedId) ? selectedId : records[0]?.id ?? null;
}
function selectionState(job, requestedId) {
  const records = buildInputRecords(job);
  const selectedId = reconcileSelectedInput(records, requestedId);
  return { records, selectedId, selectedIndex: records.findIndex(record => record.id === selectedId), selectedRecord: records.find(record => record.id === selectedId) || null };
}
function acceptsResponse(requestEpoch, activeEpoch, requestJobId = null, activeJobId = null) {
  return requestEpoch === activeEpoch && (requestJobId == null || requestJobId === activeJobId);
}
function mergeSelectedFiles(existing, incoming) {
  // Browsers do not expose absolute paths. Equal names/size/times do not prove
  // two uploads are the same file, so only deduplicate the same File object.
  const selected = [...existing];
  for (const file of incoming) if (!selected.includes(file)) selected.push(file);
  return selected;
}
function artifactsForRecord(job, record) {
  if (!record) return [];
  const report = reportForRecord(job, record) || record.report;
  const output = normalizePath(report?.deep_analysis?.output);
  const folder = output.split('/').pop();
  return (job?.artifacts || []).filter(artifact => {
    if (artifact.kind === 'report') return false;
    if (artifact.input_id != null) return String(artifact.input_id) === String(record.input_id || record.id);
    const path = normalizePath(artifact.path);
    return Boolean(output && (path.startsWith(output + '/') || (folder && path.includes('/deep/' + folder + '/'))));
  });
}
function batchReports(job) {
  return (job?.artifacts || []).filter(artifact => artifact.kind === 'report' && /^results\/report\.(json|html)$/.test(normalizePath(artifact.path)));
}
function describeProgress(job) {
  const progress = job?.progress || {};
  const records = buildInputRecords(job);
  const total = Math.max(0, Number(progress.total_files ?? records.length) || 0);
  const completed = Math.max(0, Math.min(total, Number(progress.completed_files ?? records.filter(record => terminalStates.has(record.status)).length) || 0));
  const currentIndex = progress.current_file_index != null ? Number(progress.current_file_index) : null;
  const currentName = progress.current_file_name || records.find(record => record.id === String(progress.current_file_id))?.name || '';
  const stage = terminalStates.has(job?.status) ? job.status : progress.stage || job?.status || 'queued';
  let title = stage === 'report' ? 'WRITING REPORTS' : stage === 'analysis' || job?.status === 'running' ? 'ANALYZING' : String(stage).toUpperCase();
  let message = job?.error || (stage === 'completed' ? `Analysis complete · ${completed} of ${total} files finished.` : stage === 'cancelled' ? `Cancelled · ${completed} of ${total} files finished.` : stage === 'failed' ? 'Analysis failed. Check the log.' : stage === 'queued' ? 'Waiting for the analysis engine.' : stage === 'report' ? 'Writing the batch reports.' : currentName ? `File ${currentIndex || '?'} of ${total}: ${currentName}` : 'Analyzing files…');
  if (progress.failed_files) message += ` ${progress.failed_files} file${progress.failed_files === 1 ? '' : 's'} failed.`;
  const stepNames = { triage: 'file checks', engine: 'image analysis', report: 'writing report' };
  if (stage === 'analysis' && stepNames[progress.current_step]) message += ` · ${stepNames[progress.current_step]}`;
  return { stage, title, message, completed, total, currentIndex, currentName };
}

function updatePreparation() {
  const pending = state.files.filter(file => state.previewStatus.get(file) === 'loading').length;
  $('#selection-loading').hidden = !state.preparing && pending === 0;
  $('#selection-loading-text').textContent = state.preparing ? 'Preparing file selection…' : `Loading ${pending} preview${pending === 1 ? '' : 's'}…`;
  $('#selected-files').setAttribute('aria-busy', String(state.preparing || pending > 0));
}
function renderSelection() {
  const container = $('#selected-files'); container.replaceChildren();
  for (const [index, file] of state.files.entries()) {
    const row = node('div', 'selected-file');
    const statusLabel = node('span', 'selected-file-size', formatBytes(file.size));
    if (/^image\/(png|jpeg|gif|bmp|x-ms-bmp|webp)$/.test(file.type)) {
      let url = state.objectUrls.get(file);
      if (!url) { url = URL.createObjectURL(file); state.objectUrls.set(file, url); }
      if (!state.previewStatus.has(file)) state.previewStatus.set(file, 'loading');
      const holder = node('div', 'preview-holder');
      if (state.previewStatus.get(file) === 'loading') { holder.classList.add('is-loading'); holder.append(node('span', 'loading-spinner')); statusLabel.textContent += ' · Loading preview…'; }
      const image = node('img', 'selected-file-preview'); image.alt = '';
      const settled = status => { if (!state.files.includes(file)) return; state.previewStatus.set(file, status); holder.classList.remove('is-loading'); $('.loading-spinner', holder)?.remove(); statusLabel.textContent = formatBytes(file.size) + (status === 'error' ? ' · Preview unavailable' : ''); updatePreparation(); };
      image.addEventListener('load', () => settled('ready'), { once: true });
      image.addEventListener('error', () => { image.replaceWith(node('span', 'selected-file-preview file-placeholder', 'FILE')); settled('error'); }, { once: true });
      image.src = url; holder.append(image); row.append(holder);
    } else row.append(node('span', 'selected-file-preview file-placeholder', basename(file.name).split('.').pop().slice(0, 4).toUpperCase()));
    const info = node('div'); const displayName = file.webkitRelativePath || file.name; const name = node('div', 'selected-file-name', displayName); name.title = displayName;
    info.append(name, statusLabel); row.append(info);
    const remove = node('button', 'remove-file', '×'); remove.type = 'button'; remove.setAttribute('aria-label', `Remove ${file.name}`); remove.disabled = state.busy || state.preparing;
    remove.addEventListener('click', () => { revokeFile(state.files[index]); state.files.splice(index, 1); renderSelection(); }); row.append(remove); container.append(row);
  }
  const total = state.files.reduce((sum, file) => sum + file.size, 0);
  $('#selection-summary').textContent = state.files.length ? `${state.files.length} file${state.files.length === 1 ? '' : 's'} · ${formatBytes(total)}` : 'No files selected';
  $('#clear-files').hidden = !state.files.length; $('#clear-files').disabled = state.busy || state.preparing;
  $('#choose-folder').disabled = state.busy || state.preparing;
  const waitingForEngine = !state.healthReady && $('input[name=mode]:checked').value !== 'quick';
  $('#analyze-button').disabled = state.busy || state.preparing || !state.files.length || waitingForEngine;
  $('#analyze-label').textContent = state.busy ? state.phase === 'upload' ? 'Uploading files' : 'Analysis in progress' : waitingForEngine ? 'Checking engine…' : state.files.length === 1 ? 'Analyze file' : 'Analyze files';
  updatePreparation();
}
function revokeFile(file) { if (state.objectUrls.has(file)) { URL.revokeObjectURL(state.objectUrls.get(file)); state.objectUrls.delete(file); } state.previewStatus.delete(file); }
async function addFiles(files) {
  if (state.busy || state.preparing) return;
  const incoming = Array.from(files);
  state.preparing = true; renderSelection();
  await new Promise(resolve => setTimeout(resolve, 0));
  showError('');
  const selected = mergeSelectedFiles(state.files, incoming);
  state.preparing = false;
  if (selected.length > state.maxFiles) { showError(`A batch can contain at most ${state.maxFiles} files. This selection was not added; choose a smaller folder or fewer files.`); renderSelection(); return; }
  if (selected.reduce((sum, file) => sum + file.size, 0) > state.maxBytes) { showError(`This batch exceeds the ${formatBytes(state.maxBytes)} upload limit. Choose fewer or smaller files.`); renderSelection(); return; }
  state.files = selected; renderSelection();
}
function updateSettings() {
  const quick = $('input[name=mode]:checked').value === 'quick';
  $('#module-fields').disabled = quick || state.busy;
  $('#module-details').style.opacity = quick ? '.45' : '';
  const checked = new Set($$('#module-fields input:checked').map(input => input.value));
  $('#lsb-settings').hidden = !checked.has('extractLSB');
  $('#colormap-settings').hidden = !checked.has('colorMap');
  $('#steghide-settings').hidden = !checked.has('steghide');
  $$('.dependent-settings').forEach(section => $$('input', section).forEach(input => { input.disabled = quick || state.busy || section.hidden; }));
  const operations = [...checked].filter(name => name !== 'debug').length;
  $('#mode-indicator').textContent = quick ? 'PORTABLE CHECKS' : operations ? `${operations} MODULE${operations === 1 ? '' : 'S'} SELECTED` : checked.has('debug') ? 'AUTOMATIC · DEBUG' : 'AUTOMATIC';
  renderSelection();
}
function parseIndexes(id, name, maximum) {
  const value = $(id).value.trim();
  if (!value) return [];
  const parts = value.split(/[\s,]+/);
  if (parts.some(part => !/^\d+$/.test(part) || Number(part) > maximum)) throw new Error(`${name} must contain integers from 0 to ${maximum}, separated by commas.`);
  return [...new Set(parts.map(Number))];
}
function formOptions() {
  const quick = $('input[name=mode]:checked').value === 'quick';
  const options = { quick, scan_mib: Number($('#scan-mib').value), min_string: Number($('#min-string').value), max_findings: Number($('#max-findings').value), engine: {} };
  if (!quick) {
    for (const box of $$('#module-fields input:checked')) options.engine[box.value] = true;
    // The upstream -meta hook is empty; provide useful metadata via EXIF/XMP too.
    if (options.engine.meta) { options.engine.exif = true; options.engine.xmp = true; }
    if (options.engine.extractLSB) {
      let channels = 0;
      for (const channel of ['red', 'green', 'blue', 'alpha']) { const indexes = parseIndexes(`#lsb-${channel}`, channel, 7); if (indexes.length) { options.engine[channel] = indexes; channels += indexes.length; } }
      if (!channels) throw new Error('Select at least one channel bit position for LSB extraction.');
    }
    if (options.engine.colorMap) {
      const indexes = parseIndexes('#colormap-indexes', 'Color-map indexes', 255);
      const startText = $('#colormap-start').value.trim();
      const endText = $('#colormap-end').value.trim();
      if (startText || endText) {
        const start = Number(startText); const end = Number(endText);
        if (!startText || !endText || !Number.isInteger(start) || !Number.isInteger(end) || start < 0 || end > 256 || start >= end) throw new Error('Enter a valid color-map range: start 0–255, with a larger exclusive end up to 256.');
        options.engine.colorMap = indexes; options.engine.colorMapRange = [start, end];
      } else options.engine.colorMap = indexes;
    }
    if (options.engine.steghide && $('#password').value) options.engine.password = $('#password').value;
  }
  return options;
}
function setBusy(busy) {
  state.busy = busy;
  $('#cancel-button').hidden = !busy; $('#cancel-button').disabled = state.cancelPending;
  $('#cancel-button').textContent = state.cancelPending ? 'Cancelling…' : state.phase === 'upload' ? 'Cancel upload' : 'Cancel run';
  $$('#analysis-form input').forEach(input => { input.disabled = busy; });
  $('#analysis-form').setAttribute('aria-busy', String(busy));
  $('#drop-zone').setAttribute('aria-disabled', String(busy));
  clearInterval(state.elapsedTimer);
  if (busy) state.elapsedTimer = setInterval(() => { $('#run-elapsed').textContent = elapsedText(); }, 1000);
  if (!busy) updateSettings();
  renderSelection();
}
function stopPolling() {
  clearTimeout(state.polling); state.polling = null;
  state.pollController?.abort(); state.pollController = null;
}
function renderLoading(stage, title, message, counts = {}) {
  state.phase = stage;
  const ended = ['completed', 'failed', 'cancelled', 'unavailable'].includes(stage);
  $('#run-status').hidden = false;
  $('#run-status').className = `run-status${ended ? stage === 'completed' ? ' finished' : ' failed' : ''}`;
  $('#run-status').setAttribute('aria-busy', String(!ended));
  $('#run-state').textContent = title; $('#run-message').textContent = message;
  $('#run-spinner').hidden = ended;
  $('#run-elapsed').textContent = !ended ? elapsedText() : '';
  const uploading = stage === 'upload';
  $('#transfer-progress-container').hidden = !uploading;
  $('#analysis-progress-container').hidden = uploading || !(counts.total > 0);
  if (uploading) {
    const bar = $('#transfer-progress');
    if (counts.bytesTotal > 0) {
      const percent = Math.min(100, Math.max(0, counts.bytesLoaded / counts.bytesTotal * 100));
      bar.value = percent;
      $('#transfer-progress-label').textContent = `${Math.floor(percent)}% · ${formatBytes(counts.bytesLoaded)} / ${formatBytes(counts.bytesTotal)}`;
    } else { bar.removeAttribute('value'); $('#transfer-progress-label').textContent = 'Sending files…'; }
  } else if (counts.total > 0) {
    $('#analysis-progress').max = counts.total; $('#analysis-progress').value = counts.completed || 0;
    $('#analysis-progress-label').textContent = `${counts.completed || 0} / ${counts.total} files finished`;
  }
  const stageOrder = ['upload', 'queued', 'analysis', 'report'];
  const position = stage === 'completed' ? stageOrder.length : stageOrder.indexOf(stage);
  $$('.run-stages li').forEach(item => { const index = stageOrder.indexOf(item.dataset.stage); item.classList.toggle('active', index === position); item.classList.toggle('done', position > index); });
}
function makeUploadToken() {
  if (globalThis.crypto.randomUUID) return globalThis.crypto.randomUUID();
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(16)); bytes[6] = (bytes[6] & 15) | 64; bytes[8] = (bytes[8] & 63) | 128;
  return Array.from(bytes, (value, index) => ([4, 6, 8, 10].includes(index) ? '-' : '') + value.toString(16).padStart(2, '0')).join('');
}
function uploadJob(data, epoch) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest(); state.uploadXhr = xhr;
    xhr.open('POST', '/api/jobs'); xhr.setRequestHeader('Accept', 'application/json');
    xhr.upload.addEventListener('progress', event => {
      if (!acceptsResponse(epoch, state.viewEpoch)) return;
      renderLoading('upload', 'UPLOADING', 'Transferring files to the analysis workspace.', { bytesLoaded: event.loaded, bytesTotal: event.lengthComputable ? event.total : 0 });
    });
    xhr.upload.addEventListener('load', () => {
      if (!acceptsResponse(epoch, state.viewEpoch)) return;
      $('#run-state').textContent = 'UPLOAD COMPLETE'; $('#run-message').textContent = 'Files sent. Waiting for the server to accept the analysis.';
    });
    const clear = () => { if (state.uploadXhr === xhr) state.uploadXhr = null; };
    xhr.addEventListener('load', () => {
      clear(); let body;
      try { body = JSON.parse(xhr.responseText); } catch (_) { reject(new Error(`The server returned an unreadable response (${xhr.status}).`)); return; }
      if (xhr.status < 200 || xhr.status >= 300) { const error = new Error(body.error || `Upload failed (${xhr.status}).`); error.status = xhr.status; reject(error); return; }
      resolve(body);
    });
    xhr.addEventListener('error', () => { clear(); reject(new Error('The upload connection failed. Check the server and try again.')); });
    xhr.addEventListener('abort', () => { clear(); const error = new Error('Upload cancelled.'); error.name = 'AbortError'; reject(error); });
    xhr.send(data);
  });
}
async function submitAnalysis(event) {
  event.preventDefault(); if (state.busy || state.preparing || !state.files.length) return; showError('');
  let epoch = null;
  try {
    const options = formOptions();
    if (!options.quick && !state.engineAvailable) throw new Error('Full analysis is unavailable. Install dependencies and refresh, or choose Quick scan.');
    const wordlist = !options.quick && options.engine.steghide ? $('#wordlist').files[0] : null;
    if (state.files.reduce((total, file) => total + file.size, 0) + (wordlist?.size || 0) > state.maxBytes) throw new Error(`The input files and wordlist exceed the ${formatBytes(state.maxBytes)} upload limit. Choose fewer or smaller files.`);
    const data = new FormData(); state.files.forEach(file => data.append('files', file)); data.append('options', JSON.stringify(options));
    if (wordlist) data.append('wordlist', wordlist);
    epoch = ++state.viewEpoch; state.historyRequest++; stopPolling(); state.job = null; state.selectedInputId = null; state.cancelPending = false; state.pollFailures = 0;
    state.uploadToken = makeUploadToken(); data.append('client_request_id', state.uploadToken);
    state.startedAt = Date.now(); renderLoading('upload', 'UPLOADING', 'Preparing the upload.'); setBusy(true); $('#results').hidden = true;
    const job = await uploadJob(data, epoch);
    if (!acceptsResponse(epoch, state.viewEpoch)) return;
    state.uploadToken = null; showJob(job); schedulePoll(job.id, epoch); refreshHistory();
    $('#password').value = '';
  } catch (error) {
    if (epoch !== null && !acceptsResponse(epoch, state.viewEpoch)) return;
    if (epoch !== null && state.uploadToken && !error.status && error.name !== 'AbortError') {
      try { await request(`/api/uploads/${encodeURIComponent(state.uploadToken)}/cancel`, { method: 'POST' }); }
      catch (_) { error.message += ' Server acceptance is unknown; check History before retrying.'; }
      if (!acceptsResponse(epoch, state.viewEpoch)) return;
    }
    if (epoch !== null) { state.uploadToken = null; setBusy(false); renderLoading(error.name === 'AbortError' ? 'cancelled' : 'failed', error.name === 'AbortError' ? 'CANCELLED' : 'UPLOAD FAILED', error.message); }
    if (error.name !== 'AbortError') showError(error.message);
  }
}
function schedulePoll(id, epoch = state.viewEpoch) {
  clearTimeout(state.polling);
  if (!acceptsResponse(epoch, state.viewEpoch, id, state.job?.id) || terminalStates.has(state.job?.status)) return;
  state.polling = setTimeout(() => pollJob(id, epoch), 1000);
}
async function pollJob(id, epoch = state.viewEpoch) {
  if (!acceptsResponse(epoch, state.viewEpoch, id, state.job?.id)) return;
  try {
    const controller = new AbortController(); state.pollController = controller;
    const job = await request(`/api/jobs/${encodeURIComponent(id)}`, { signal: controller.signal });
    if (!acceptsResponse(epoch, state.viewEpoch, id, state.job?.id)) return;
    state.pollFailures = 0;
    showJob(job);
    if (terminalStates.has(job.status)) { setBusy(false); refreshHistory(); } else schedulePoll(id, epoch);
  } catch (error) {
    if (error.name === 'AbortError' || !acceptsResponse(epoch, state.viewEpoch, id, state.job?.id)) return;
    state.pollFailures++;
    if ([403, 404].includes(error.status) || state.pollFailures >= 5) {
      stopPolling(); state.cancelPending = false; setBusy(false);
      const message = error.status === 404 ? 'This analysis is no longer available. Open History or start a new run.' : 'Connection lost. The analysis may still be running; reopen it from History to check.';
      renderLoading('unavailable', 'UNAVAILABLE', message); showError(message); return;
    }
    $('#run-message').textContent = `Connection interrupted. Retrying (${state.pollFailures}/5)…`;
    state.polling = setTimeout(() => pollJob(id, epoch), 3000);
  }
}
function elapsedText() {
  if (!state.startedAt) return '';
  const seconds = Math.max(0, Math.floor((Date.now() - state.startedAt) / 1000));
  return seconds < 60 ? `${seconds}s elapsed` : `${Math.floor(seconds / 60)}m ${seconds % 60}s elapsed`;
}
function showJob(job) {
  // A delayed cancel/history response cannot reopen a run already seen as finished.
  if (state.job?.id === job.id && terminalStates.has(state.job.status) && !terminalStates.has(job.status)) return;
  state.job = job;
  const running = !terminalStates.has(job.status);
  const progress = describeProgress(job);
  if (job.cancel_requested && running) { state.cancelPending = true; progress.title = 'CANCELLING'; progress.message = 'Stopping the analysis and its child processes…'; }
  renderLoading(progress.stage, progress.title, progress.message, progress);
  const logs = stripAnsi(job.logs || '');
  $('#results').hidden = false; $('#result-status').textContent = `${job.status}${job.exit_code !== undefined && job.exit_code !== null ? ` · EXIT ${job.exit_code}` : ''}`;
  const logElement = $('#engine-log'); const nearBottom = logElement.scrollHeight - logElement.scrollTop - logElement.clientHeight < 80; logElement.textContent = logs || 'Waiting for engine output…'; if (nearBottom) logElement.scrollTop = logElement.scrollHeight;
  const selection = selectionState(job, state.selectedInputId); state.selectedInputId = selection.selectedId;
  const select = $('#result-file');
  const fileKey = JSON.stringify([job.id, ...selection.records.map(record => [record.id, record.name])]);
  if (select.dataset.fileKey !== fileKey) {
    select.replaceChildren();
    select.dataset.fileKey = fileKey;
    selection.records.forEach((record, index) => { const option = node('option', '', `${index + 1}. ${record.name}`); option.value = record.id; option.title = record.path || record.name; select.append(option); });
    if (!selection.records.length) { const option = node('option', '', 'No input files'); option.value = ''; select.append(option); }
  }
  select.value = state.selectedInputId || ''; select.disabled = !selection.records.length;
  updateSelectedContext(selection);
  renderReportLinks(); renderFileResults(); renderImages(); renderArtifacts();
  if (!running) state.cancelPending = false;
  setBusy(running);
}
function stripAnsi(text) { return String(text).replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, ''); }
function currentRecord() { return selectionState(state.job, state.selectedInputId).selectedRecord; }
function currentFile() { const record = currentRecord(); return record ? reportForRecord(state.job, record) || record.report : null; }
function updateSelectedContext(selection = selectionState(state.job, state.selectedInputId)) {
  const record = selection.selectedRecord;
  $('#selected-context').textContent = record ? `${record.name} · ${record.status}${record.error ? ' · ' + record.error : ''}` : 'No input selected';
  $('#file-position').textContent = `${selection.selectedIndex + 1} / ${selection.records.length}`;
  $('#previous-file').disabled = selection.selectedIndex <= 0; $('#next-file').disabled = selection.selectedIndex < 0 || selection.selectedIndex >= selection.records.length - 1;
}
function selectInput(id) {
  const selection = selectionState(state.job, id); state.selectedInputId = selection.selectedId;
  $('#result-file').value = state.selectedInputId || ''; $('#string-search').value = '';
  updateSelectedContext(selection); renderFileResults(); renderImages(); renderArtifacts();
}
function empty(container, title, description) { const block = node('div', 'empty-state'); block.append(node('strong', '', title), node('span', '', description)); container.append(block); }
function renderReportLinks() {
  const container = $('#report-links'); container.replaceChildren();
  for (const extension of ['json', 'html']) {
    const artifact = batchReports(state.job).find(item => normalizePath(item.path) === `results/report.${extension}`);
    if (!artifact) continue;
    const link = node('a', '', `${extension.toUpperCase()} report`); link.href = downloadUrl(artifact.url); link.setAttribute('download', ''); container.append(link);
  }
}
function renderFileResults() { renderOverview(); renderStrings(); renderSignatures(); }
function factsRow(label, content) {
  const row = node('div', 'facts-row'); row.append(node('dt', '', label)); const value = node('dd'); if (typeof content === 'string') value.textContent = content; else value.append(content); row.append(value); return row;
}
function renderOverview() {
  const container = $('#overview-content'); container.replaceChildren(); const file = currentFile();
  if (!file) {
    const record = currentRecord(); const ended = terminalStates.has(record?.status) || terminalStates.has(state.job?.status);
    empty(container, ended ? record?.status === 'cancelled' || state.job?.status === 'cancelled' ? 'This input was cancelled.' : 'No report for this input.' : record?.status === 'running' ? 'Analyzing this input…' : 'This input is waiting.', record?.error || state.job?.error || (ended ? 'No findings were produced. Review the batch log for details.' : 'Findings appear here as this file is processed. You can select any input while the batch runs.'));
    renderErrors(container); return;
  }
  const grid = node('div', 'overview-grid'); const facts = node('dl', 'facts');
  facts.append(factsRow('File type', file.header_type || 'Unknown'), factsRow('File size', `${formatBytes(file.size_bytes)} · ${Number(file.size_bytes).toLocaleString()} bytes`));
  const hash = node('div', 'hash-line'); hash.append(node('code', 'hash-value', file.sha256 || '—')); const copy = node('button', 'copy-hash', 'COPY'); copy.type = 'button'; copy.setAttribute('aria-label', 'Copy SHA-256 hash'); copy.addEventListener('click', () => copyText(file.sha256, 'SHA-256 copied')); hash.append(copy); facts.append(factsRow('SHA-256', hash));
  facts.append(factsRow('Hint scan', `${formatBytes(file.scanned_bytes)}${file.scan_truncated ? ' · partial scan' : ' · complete input'}`));
  const engine = file.deep_analysis;
  facts.append(factsRow('Analysis', engine ? `${engine.status}${engine.error ? ` · ${engine.error}` : ''}` : 'File checks complete'));
  facts.append(factsRow('Readable strings', `${(file.strings || []).length}${file.strings_limited ? '+' : ''} retained`), factsRow('Signature hints', `${(file.signature_hints || []).length}${file.signatures_limited ? '+' : ''} retained`));
  const side = node('div', 'overview-side'); const entropy = node('div'); entropy.append(node('p', 'eyebrow', 'BYTE ENTROPY')); const reading = node('div', 'entropy-reading'); reading.style.marginTop = '12px'; reading.append(node('strong', '', Number(file.entropy_bits_per_byte || 0).toFixed(4)), node('span', '', '/ 8 bits per byte')); entropy.append(reading); const scale = node('div', 'entropy-scale'); const fill = node('span'); fill.style.width = `${Math.max(0, Math.min(100, Number(file.entropy_bits_per_byte || 0) / 8 * 100))}%`; scale.append(fill); entropy.append(scale); const labels = node('div', 'entropy-labels'); labels.append(node('span', '', '0 / LOW'), node('span', '', '8 / HIGH')); entropy.append(labels); const explanation = node('p', 'small muted', 'High randomness can indicate compression or encryption. It is not a steganography verdict.'); explanation.style.marginTop = '14px'; entropy.append(explanation); side.append(entropy);
  const trailing = file.png_trailing || {}; const note = node('div', 'findings-note'); note.append(node('h3', '', 'PNG trailing data'));
  const found = Number(trailing.size_bytes || 0) > 0; const text = found ? `${Number(trailing.size_bytes).toLocaleString()} bytes follow the IEND marker at offset 0x${Number(trailing.offset).toString(16)}.` : trailing.status === 'iend_found' ? 'No bytes found after the IEND marker.' : trailing.status === 'not_png' ? 'Not a PNG. See the log for trailing-data checks.' : 'PNG structure was incomplete or malformed, or exceeded the hint scan limit.';
  note.append(node('p', found ? 'finding-emphasis' : '', text)); side.append(note); grid.append(facts, side); container.append(grid);
  if (file.warnings?.length) { const warnings = node('ul', 'warning-list'); file.warnings.forEach(warning => warnings.append(node('li', '', warning))); container.append(warnings); }
  renderErrors(container);
}
function renderErrors(container) {
  const record = currentRecord();
  const errors = (state.job?.report?.errors || []).filter(error => !record || pathsMatch(error.path, record.report?.path || record.path));
  if (errors.length) { const list = node('ul', 'warning-list'); errors.forEach(error => list.append(node('li', '', `${basename(error.path)}: ${error.error}`))); container.append(list); }
}
function makeTable(headers) {
  const scroll = node('div', 'table-scroll'); const table = node('table', 'data-table'); const head = node('thead'); const row = node('tr'); headers.forEach(label => { const th = node('th', '', label); th.scope = 'col'; row.append(th); }); head.append(row); const body = node('tbody'); table.append(head, body); scroll.append(table); return { scroll, body };
}
function offsetCell(offset) { const cell = node('td', 'offset-cell', `0x${Number(offset).toString(16).toUpperCase()}`); cell.append(node('small', '', `${Number(offset).toLocaleString()} bytes`)); return cell; }
function renderStrings() {
  const container = $('#strings-content'); container.replaceChildren(); const file = currentFile(); const all = file?.strings || []; $('#count-strings').textContent = all.length ? `${all.length}${file.strings_limited ? '+' : ''}` : '';
  const query = $('#string-search').value.trim().toLocaleLowerCase(); const strings = all.filter(item => item.text.toLocaleLowerCase().includes(query)); $('#string-count').textContent = `${strings.length} OF ${all.length} RETAINED`;
  if (!strings.length) { empty(container, query ? 'No matching strings.' : file ? 'No strings found.' : 'No strings available for this input yet.', query ? 'Try another search term.' : file ? 'Try a lower minimum string length or a larger hint scan.' : currentRecord()?.error || 'Readable strings appear when this input has been checked.'); return; }
  const { scroll, body } = makeTable(['Offset', 'Length', 'Readable text']);
  strings.forEach(item => { const row = node('tr'); row.append(offsetCell(item.offset), node('td', '', item.length)); const text = node('td'); text.append(node('code', '', item.text + (item.preview_truncated ? '…' : ''))); row.append(text); body.append(row); }); container.append(scroll);
}
function renderSignatures() {
  const container = $('#signatures-content'); container.replaceChildren(); const file = currentFile(); const signatures = file?.signature_hints || []; $('#count-signatures').textContent = signatures.length ? `${signatures.length}${file.signatures_limited ? '+' : ''}` : '';
  if (!signatures.length) { empty(container, file ? 'No signature hints found.' : 'No signature results for this input yet.', file ? 'No known patterns matched within the hint scan limit.' : currentRecord()?.error || 'Known byte-pattern matches appear when this input has been checked.'); return; }
  const { scroll, body } = makeTable(['Offset', 'Signature', 'Location']); signatures.forEach(item => { const row = node('tr'); row.append(offsetCell(item.offset), node('td', '', item.type), node('td', '', item.embedded ? 'Embedded hint' : 'File header')); body.append(row); }); container.append(scroll);
}
function imageEntry(artifact) {
  const entry = node('div', 'image-item'); const button = node('button', 'image-open is-loading'); button.type = 'button'; button.setAttribute('aria-label', `Inspect ${artifact.name}`); button.setAttribute('aria-busy', 'true');
  const spinner = node('span', 'loading-spinner'); spinner.setAttribute('aria-hidden', 'true'); button.append(spinner);
  const image = node('img'); image.alt = artifact.name; image.loading = 'lazy';
  image.addEventListener('load', () => { spinner.remove(); button.classList.remove('is-loading'); button.setAttribute('aria-busy', 'false'); }, { once: true });
  image.addEventListener('error', () => { button.disabled = true; button.classList.remove('is-loading'); button.setAttribute('aria-busy', 'false'); button.replaceChildren(node('span', 'small muted', 'Preview unavailable')); }, { once: true });
  image.src = artifact.url; button.append(image); button.addEventListener('click', () => showImage(artifact));
  const caption = node('div', 'image-caption'); const name = node('span', '', artifact.name); name.title = artifact.name; const link = node('a', '', '↓'); link.href = downloadUrl(artifact.url); link.setAttribute('download', ''); link.setAttribute('aria-label', `Download ${artifact.name}`); caption.append(name, link); entry.append(button, caption); return entry;
}
function isImage(item) { return item.kind === 'image'; }
function renderImages() {
  const container = $('#images-content'); const record = currentRecord(); const originals = record?.upload && isImage(record.upload) ? [record.upload] : []; const generated = artifactsForRecord(state.job, record).filter(item => item.kind === 'image'); $('#count-images').textContent = generated.length || '';
  const key = JSON.stringify([state.job?.id, record?.id, ...originals.map(item => item.url), ...generated.map(item => [item.url, item.size])]);
  if (container.dataset.renderKey === key) return; container.dataset.renderKey = key; container.replaceChildren();
  if (!originals.length && !generated.length) { empty(container, 'No images to display.', 'Quick scans do not generate image outputs.'); return; }
  for (const [title, items] of [['Inputs', originals], ['Generated images', generated]]) { if (!items.length) continue; container.append(node('h3', 'image-section-title', `${title} / ${items.length}`)); const grid = node('div', 'image-grid'); items.forEach(item => grid.append(imageEntry(item))); container.append(grid); }
  if (!generated.length) container.append(node('p', 'panel-caption', 'No generated images for this input.'));
}
function renderArtifacts() {
  const container = $('#files-content'); container.replaceChildren(); const record = currentRecord(); const artifacts = artifactsForRecord(state.job, record); const reports = batchReports(state.job); $('#count-files').textContent = artifacts.length || '';
  const groups = [['Input', record?.upload ? [record.upload] : []], ['Outputs for this input', artifacts], ['Batch reports · all inputs', reports]];
  if (!groups.some(([, items]) => items.length)) { empty(container, 'No files available.', 'Reports and recovered files appear here when available.'); return; }
  for (const [title, items] of groups) {
    if (!items.length) continue; container.append(node('h3', 'image-section-title', title));
    for (const artifact of items) { const row = node('div', 'file-download'); row.append(node('span', 'file-type', (artifact.kind || 'file').toUpperCase())); const description = node('div'); description.append(node('span', 'artifact-name', artifact.name)); if (artifact.path !== artifact.name) description.append(node('span', 'artifact-path', artifact.path)); row.append(description, node('span', 'artifact-size', formatBytes(artifact.size))); const link = node('a', '', 'Download'); link.href = downloadUrl(artifact.url); link.setAttribute('download', ''); row.append(link); container.append(row); }
  }
}
function showImage(artifact) {
  $('#image-dialog-title').textContent = artifact.name; $('#image-dialog-download').href = downloadUrl(artifact.url);
  const image = $('#image-dialog-image'); const loading = $('#image-loading'); loading.hidden = false; $('#image-loading-text').textContent = 'Loading image…'; image.hidden = true;
  image.onload = () => { loading.hidden = true; image.hidden = false; };
  image.onerror = () => { $('#image-loading-text').textContent = 'Preview unavailable. You can still download this file.'; $('.loading-spinner', loading).hidden = true; };
  $('.loading-spinner', loading).hidden = false; image.src = artifact.url; image.alt = artifact.name; $('#image-dialog').showModal();
}
function selectTab(name, focus = false) {
  state.activeTab = name;
  $$('.result-tab').forEach(tab => { const selected = tab.dataset.tab === name; tab.setAttribute('aria-selected', String(selected)); tab.tabIndex = selected ? 0 : -1; if (selected && focus) tab.focus(); });
  $$('.result-panel').forEach(panel => { panel.hidden = panel.id !== `panel-${name}`; });
}
async function refreshHealth() {
  try {
    const data = await request('/api/health'); state.engineAvailable = Boolean(data.engine_available); state.maxBytes = data.max_upload_bytes || state.maxBytes;
    const missingTools = Object.entries(data.native_tools || {}).filter(([, available]) => !available).map(([name]) => name);
    const warnings = Array.isArray(data.warnings) ? data.warnings.filter(Boolean) : [];
    const incomplete = warnings.length > 0 || missingTools.length > 0;
    $('#engine-status').className = `engine-status ${state.engineAvailable && !incomplete ? 'available' : 'unavailable'}`;
    $('#engine-status-text').textContent = state.engineAvailable ? incomplete ? 'Check setup' : 'Ready' : 'Quick scan only';
    $('#upload-limit').textContent = `MAX ${formatBytes(state.maxBytes)} / BATCH`;
    $('#engine-notice').hidden = state.engineAvailable && !incomplete;
    $('#engine-notice-title').textContent = state.engineAvailable ? 'Some tools are unavailable.' : 'Full analysis is unavailable.';
    $('#engine-notice-text').textContent = !state.engineAvailable ? 'Install dependencies in WSL/Linux to enable full analysis.' : warnings.length ? warnings.join(' ') : `Missing native tools: ${missingTools.join(', ')}. Some modules may fail; run cipherlens-install-deps in the server environment.`;
    $('#engine-status').title = data.engine_error || warnings.join(' ') || (incomplete ? `Missing: ${missingTools.join(', ')}` : 'Ready for full analysis');
  } catch (error) { $('#engine-status-text').textContent = 'Server unavailable'; showError(error.message); }
  finally { state.healthReady = true; renderSelection(); }
}
async function refreshHistory() {
  const serial = ++state.historyRefresh;
  $('#history-list').setAttribute('aria-busy', 'true');
  if (!state.history.length) $('#history-list').textContent = 'Loading analyses…';
  try {
    const response = await request('/api/jobs'); if (serial !== state.historyRefresh) return; state.history = response.jobs || []; const container = $('#history-list'); container.replaceChildren();
    if (!state.history.length) { container.append(node('p', 'small muted', 'No analyses yet.')); return; }
    for (const job of state.history) { const row = node('div', 'history-entry'); const button = node('button'); button.type = 'button'; const names = (job.uploads || []).map(file => file.name); button.append(node('strong', '', names.join(', ') || `Analysis ${job.id.slice(0, 8)}`)); const date = new Date(job.created_at); const time = node('time', '', Number.isNaN(date.getTime()) ? job.created_at : date.toLocaleString()); if (!Number.isNaN(date.getTime())) time.dateTime = date.toISOString(); button.append(time); button.addEventListener('click', () => loadHistoryJob(job.id)); row.append(button, node('span', 'meta-label', job.status)); container.append(row); }
  } catch (_) { if (serial === state.historyRefresh) $('#history-list').textContent = 'Recent analyses could not be loaded.'; }
  finally { if (serial === state.historyRefresh) $('#history-list').setAttribute('aria-busy', 'false'); }
}
async function loadHistoryJob(id) {
  if (state.busy && state.job?.id !== id) { toast('Finish or cancel the current run before opening another.'); return; }
  const serial = ++state.historyRequest; const epoch = state.viewEpoch;
  $('#history-list').setAttribute('aria-busy', 'true');
  try {
    const job = await request(`/api/jobs/${encodeURIComponent(id)}`);
    if (serial !== state.historyRequest || !acceptsResponse(epoch, state.viewEpoch)) return;
    const sameJob = state.job?.id === id;
    stopPolling(); const nextEpoch = ++state.viewEpoch;
    if (!sameJob) { state.selectedInputId = null; $('#string-search').value = ''; }
    state.startedAt = new Date(job.created_at).getTime(); state.cancelPending = Boolean(job.cancel_requested); state.pollFailures = 0;
    showError(''); showJob(job); if (!terminalStates.has(job.status)) schedulePoll(id, nextEpoch);
    $('#history-panel').close(); $('#results').scrollIntoView({ behavior: window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' });
  } catch (error) { if (serial === state.historyRequest && acceptsResponse(epoch, state.viewEpoch)) showError(error.message); }
  finally { if (serial === state.historyRequest) $('#history-list').setAttribute('aria-busy', 'false'); }
}

async function cancelCurrent() {
  if (!state.busy || state.cancelPending) return;
  if (state.uploadToken) {
    const token = state.uploadToken; const xhr = state.uploadXhr; const epoch = ++state.viewEpoch;
    state.uploadToken = null; state.cancelPending = true; state.historyRequest++; stopPolling();
    xhr?.abort(); renderLoading('queued', 'CANCELLING UPLOAD', 'Stopping the transfer and confirming cancellation with the server…'); setBusy(true);
    try {
      const response = await request(`/api/uploads/${encodeURIComponent(token)}/cancel`, { method: 'POST' });
      if (!acceptsResponse(epoch, state.viewEpoch)) return;
      if (response.job_id) {
        const job = await request(`/api/jobs/${encodeURIComponent(response.job_id)}`);
        if (!acceptsResponse(epoch, state.viewEpoch)) return;
        showJob(job); if (!terminalStates.has(job.status)) schedulePoll(job.id, epoch);
      } else { state.cancelPending = false; setBusy(false); renderLoading('cancelled', 'UPLOAD CANCELLED', 'The upload was cancelled. No analysis was started.'); }
      refreshHistory();
    } catch (error) {
      if (!acceptsResponse(epoch, state.viewEpoch)) return;
      state.cancelPending = false; setBusy(false); renderLoading('unavailable', 'UPLOAD STOPPED', 'The transfer stopped, but server cancellation could not be confirmed. Check History.'); showError(error.message);
    }
    return;
  }
  const id = state.job?.id; const epoch = state.viewEpoch; if (!id) return;
  state.cancelPending = true; setBusy(true); $('#run-state').textContent = 'CANCELLING'; $('#run-message').textContent = 'Stopping the analysis and its child processes…';
  try {
    const job = await request(`/api/jobs/${encodeURIComponent(id)}/cancel`, { method: 'POST' });
    if (!acceptsResponse(epoch, state.viewEpoch, id, state.job?.id)) return;
    showJob(job); if (!terminalStates.has(job.status)) schedulePoll(id, epoch); else refreshHistory();
  } catch (error) { if (acceptsResponse(epoch, state.viewEpoch, id, state.job?.id)) { state.cancelPending = false; setBusy(true); showError(error.message); } }
}

function initializeUI() {
$('#analysis-form').addEventListener('submit', submitAnalysis);
$('#analysis-form').addEventListener('invalid', event => { const details = event.target.closest('details'); if (details) details.open = true; }, true);
$('#drop-zone').addEventListener('click', () => { if (!state.busy) $('#file-input').click(); });
$('#drop-zone').addEventListener('keydown', event => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); if (!state.busy) $('#file-input').click(); } });
$('#file-input').addEventListener('change', event => { addFiles(event.target.files); event.target.value = ''; });
$('#choose-folder').addEventListener('click', () => { if (!state.busy) $('#folder-input').click(); });
$('#folder-input').addEventListener('change', event => { addFiles(event.target.files); event.target.value = ''; });
for (const type of ['dragenter', 'dragover']) $('#drop-zone').addEventListener(type, event => { event.preventDefault(); if (!state.busy) $('#drop-zone').classList.add('dragging'); });
for (const type of ['dragleave', 'drop']) $('#drop-zone').addEventListener(type, event => { event.preventDefault(); $('#drop-zone').classList.remove('dragging'); if (type === 'drop') addFiles(event.dataTransfer.files); });
window.addEventListener('dragover', event => event.preventDefault()); window.addEventListener('drop', event => event.preventDefault());
$('#clear-files').addEventListener('click', () => { state.files.forEach(revokeFile); state.files = []; renderSelection(); });
$$('input[name=mode], #module-fields input').forEach(input => input.addEventListener('change', updateSettings));
$('#cancel-button').addEventListener('click', cancelCurrent);
$('#result-file').addEventListener('change', event => selectInput(event.target.value));
$('#previous-file').addEventListener('click', () => { const selection = selectionState(state.job, state.selectedInputId); const previous = selection.records[selection.selectedIndex - 1]; if (previous) selectInput(previous.id); });
$('#next-file').addEventListener('click', () => { const selection = selectionState(state.job, state.selectedInputId); const next = selection.records[selection.selectedIndex + 1]; if (next) selectInput(next.id); });
$('#string-search').addEventListener('input', renderStrings);
$$('.result-tab').forEach(tab => tab.addEventListener('click', () => selectTab(tab.dataset.tab)));
$('.result-tabs').addEventListener('keydown', event => { if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return; event.preventDefault(); const tabs = $$('.result-tab'); const index = tabs.findIndex(tab => tab.dataset.tab === state.activeTab); const next = event.key === 'Home' ? 0 : event.key === 'End' ? tabs.length - 1 : (index + (event.key === 'ArrowRight' ? 1 : -1) + tabs.length) % tabs.length; selectTab(tabs[next].dataset.tab, true); });
$('#copy-log').addEventListener('click', () => copyText(stripAnsi(state.job?.logs || ''), 'Engine log copied'));
$('#history-toggle').addEventListener('click', () => { const panel = $('#history-panel'); panel.hidden = false; panel.showModal(); $('#history-toggle').setAttribute('aria-expanded', 'true'); refreshHistory(); });
$('#history-close').addEventListener('click', () => $('#history-panel').close());
$('#history-panel').addEventListener('close', () => { $('#history-panel').hidden = true; $('#history-toggle').setAttribute('aria-expanded', 'false'); $('#history-toggle').focus({ preventScroll: true }); });
$('#image-close').addEventListener('click', () => $('#image-dialog').close());
for (const dialog of [$('#image-dialog'), $('#history-panel')]) dialog.addEventListener('click', event => { if (event.target === dialog) { const bounds = dialog.getBoundingClientRect(); if (event.clientX < bounds.left || event.clientX > bounds.right || event.clientY < bounds.top || event.clientY > bounds.bottom) dialog.close(); } });
window.addEventListener('beforeunload', () => state.files.forEach(revokeFile));
updateSettings(); renderSelection(); refreshHealth(); refreshHistory();
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { normalizePath, pathsMatch, buildInputRecords, reportForRecord, artifactsForRecord, reconcileSelectedInput, selectionState, acceptsResponse, mergeSelectedFiles, batchReports, describeProgress };
}
if (typeof document !== 'undefined') initializeUI();
