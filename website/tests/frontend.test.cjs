'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  buildInputRecords, reportForRecord, artifactsForRecord, reconcileSelectedInput,
  selectionState, acceptsResponse, batchReports, describeProgress,
} = require('../static/app.js');

function batch() {
  return {
    id: 'batch-a', status: 'completed',
    uploads: [
      { input_id: '001', name: 'same.png', path: 'inputs/001/same.png', status: 'completed', url: '/input-1' },
      { input_id: '002', name: 'same.png', path: 'inputs/002/same.png', status: 'completed', url: '/input-2' },
    ],
    // Deliberately reversed: report order must never determine file ownership.
    report: { files: [
      { input_id: '002', path: '/jobs/batch-a/inputs/002/same.png', sha256: 'second-hash', strings: [{ text: 'SECOND INPUT' }], signature_hints: [{ type: 'PNG' }], deep_analysis: { status: 'completed', output: '/jobs/batch-a/results/deep/same-bbbb' } },
      { input_id: '001', path: '/jobs/batch-a/inputs/001/same.png', sha256: 'first-hash', strings: [{ text: 'FIRST INPUT' }], signature_hints: [{ type: 'JPEG' }], deep_analysis: { status: 'completed', output: '/jobs/batch-a/results/deep/same-aaaa' } },
    ], errors: [] },
    artifacts: [
      { input_id: '001', kind: 'image', name: 'channel.png', path: 'results/deep/same-aaaa/channel.png' },
      { input_id: '002', kind: 'image', name: 'channel.png', path: 'results/deep/same-bbbb/channel.png' },
      { input_id: '001', kind: 'file', name: 'report.json', path: 'results/deep/same-aaaa/report.json' },
      { input_id: null, kind: 'report', name: 'report.json', path: 'results/report.json' },
      { input_id: null, kind: 'report', name: 'report.html', path: 'results/report.html' },
    ],
    progress: { stage: 'completed', total_files: 2, completed_files: 2, failed_files: 0 },
  };
}

test('same-named inputs have distinct reports, hashes, strings and signatures', () => {
  const job = batch(); const records = buildInputRecords(job);
  assert.equal(records.length, 2);
  assert.deepEqual(records.map(record => record.id), ['001', '002']);
  assert.deepEqual(records.map(record => record.report.sha256), ['first-hash', 'second-hash']);
  const second = selectionState(job, '002').selectedRecord;
  assert.equal(reportForRecord(job, second).strings[0].text, 'SECOND INPUT');
  assert.equal(second.report.signature_hints[0].type, 'PNG');
});

test('reopening the same history job preserves the second input consistently', () => {
  const job = batch(); const previous = selectionState(job, '002');
  const reopened = selectionState(JSON.parse(JSON.stringify(job)), previous.selectedId);
  assert.equal(reopened.selectedId, '002');
  assert.equal(reopened.selectedIndex, 1);
  assert.equal(reopened.selectedRecord.report.sha256, 'second-hash');
  assert.equal(reopened.records[reopened.selectedIndex].id, reopened.selectedId);
});

test('polling a partial batch does not replace the selected second file with the first', () => {
  const partial = batch(); partial.status = 'running';
  partial.report.files = partial.report.files.filter(file => file.input_id === '001');
  partial.uploads[1].status = 'running';
  const selection = selectionState(partial, '002');
  assert.equal(selection.selectedId, '002');
  assert.equal(selection.selectedRecord.report, null);
  assert.equal(selection.selectedRecord.status, 'running');
  const completed = selectionState(batch(), selection.selectedId);
  assert.equal(completed.selectedRecord.report.sha256, 'second-hash');
});

test('failed inputs remain selectable without borrowing a successful input report', () => {
  const job = batch(); job.status = 'failed';
  job.uploads[0].status = 'failed'; job.uploads[0].error = 'could not read first input';
  job.report.files = job.report.files.filter(file => file.input_id === '002');
  job.report.errors.push({ path: '/jobs/batch-a/inputs/001/same.png', error: 'could not read first input' });
  const selection = selectionState(job, '001');
  assert.equal(selection.records.length, 2);
  assert.equal(selection.selectedRecord.status, 'failed');
  assert.equal(selection.selectedRecord.report, null);
  assert.match(selection.selectedRecord.error, /first input/);
});

test('cancelled uploads without a report are not described as completed or still running', () => {
  const job = { id: 'cancelled', status: 'cancelled', uploads: [{ name: 'x.png', path: 'inputs/001/x.png' }], report: null };
  const selection = selectionState(job, null);
  assert.equal(selection.selectedRecord.status, 'cancelled');
  assert.equal(selection.selectedRecord.report, null);
  assert.equal(describeProgress(job).stage, 'cancelled');
});

test('new or missing selection resolves to an existing input; an empty job resolves to none', () => {
  const records = buildInputRecords(batch());
  assert.equal(reconcileSelectedInput(records, '001'), '001');
  assert.equal(reconcileSelectedInput(records, 'missing'), '001');
  assert.equal(reconcileSelectedInput([], '002'), null);
  assert.equal(selectionState(null, '002').selectedRecord, null);
});

test('images and files use exact input ownership, even with duplicate artifact names', () => {
  const job = batch(); const selection = selectionState(job, '002');
  assert.deepEqual(artifactsForRecord(job, selection.selectedRecord).map(artifact => artifact.path), ['results/deep/same-bbbb/channel.png']);
  assert.equal(artifactsForRecord(job, selection.records[0]).length, 2);
});

test('batch report links cannot be shadowed by a carved file named report.json', () => {
  const job = batch();
  job.artifacts.unshift({ kind: 'report', name: 'report.html', path: 'results/deep/same-aaaa/results/report.html' });
  assert.deepEqual(batchReports(job).map(artifact => artifact.path), ['results/report.json', 'results/report.html']);
});

test('legacy jobs without input IDs match full upload paths, not basenames', () => {
  const job = batch();
  job.uploads.forEach(upload => { delete upload.input_id; delete upload.status; });
  job.report.files.forEach(file => { delete file.input_id; file.path = file.path.replaceAll('/', '\\'); });
  job.artifacts.forEach(artifact => { delete artifact.input_id; });
  const records = buildInputRecords(job);
  assert.equal(records.length, 2);
  assert.deepEqual(records.map(record => record.report.sha256), ['first-hash', 'second-hash']);
  assert.deepEqual(artifactsForRecord(job, records[1]).map(artifact => artifact.path), ['results/deep/same-bbbb/channel.png']);
});

test('old responses from a history view, cancelled upload or previous job are ignored', () => {
  assert.equal(acceptsResponse(4, 5), false);
  assert.equal(acceptsResponse(5, 5, 'old-job', 'new-job'), false);
  assert.equal(acceptsResponse(5, 5, 'new-job', 'new-job'), true);
  assert.equal(acceptsResponse(5, 5), true);
});

test('analysis progress uses real completed counts and the current second input', () => {
  const job = batch(); job.status = 'running'; job.uploads[1].status = 'running';
  job.progress = { stage: 'analysis', total_files: 2, completed_files: 1, current_file_id: '002', current_file_index: 2, current_file_name: 'clouds.png', current_step: 'engine' };
  const progress = describeProgress(job);
  assert.equal(progress.completed, 1); assert.equal(progress.total, 2);
  assert.equal(progress.currentIndex, 2); assert.equal(progress.currentName, 'clouds.png');
  assert.match(progress.message, /File 2 of 2: clouds\.png/);
  assert.match(progress.message, /image analysis/);
});

test('queued, report-writing, failed and completed stages are distinct', () => {
  const job = batch(); job.status = 'queued'; job.progress.stage = 'queued';
  assert.equal(describeProgress(job).title, 'QUEUED');
  job.status = 'running'; job.progress.stage = 'report';
  assert.equal(describeProgress(job).title, 'WRITING REPORTS');
  job.status = 'completed';
  assert.match(describeProgress(job).message, /2 of 2 files finished/);
  job.status = 'failed'; job.error = 'native tool failed'; job.progress.failed_files = 1;
  assert.match(describeProgress(job).message, /native tool failed.*1 file failed/);
});
