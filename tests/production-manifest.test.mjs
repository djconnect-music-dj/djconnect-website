import { createHash } from 'node:crypto';
import assert from 'node:assert/strict';
import test from 'node:test';
import { verifyProductionManifest } from '../scripts/verify-production-manifest.mjs';

const core = '/repos/djconnect-music-dj/djconnect';
const website = '/repos/djconnect-music-dj/djconnect-website';
const directory = 'docs/release/website-manifests';
const coreHead = 'a'.repeat(40);
const approval = 'b'.repeat(40);
const prHead = 'c'.repeat(40);
const request = {
  manifest_id: 'release-website-test',
  candidate_sha: 'd'.repeat(40),
  artifact_id: '10',
  artifact_sha256: 'e'.repeat(64),
  target: 'cloudflare_pages_production',
  platform_version: '4.1',
  release_profile: 'INTERNAL_RELEASE',
};

function fixture(override = {}) {
  const manifest = {
    ...request, schema_version: 1, kind: 'platform_release_operational_manifest',
    status: 'APPROVED_TARGET_DEPLOYMENT_OPERATIONAL', approval: { state: 'APPROVED' },
    action: 'deployment', execution_mode: 'execute', repository: website.slice(7),
    artifact_run: '11', validation_run: '12', required_targets: [{ target: request.target, required: true }],
    production_rollback: { deployment_id: '00000000-0000-0000-0000-000000000001', commit: 'f'.repeat(40), branch: 'main' },
    ...override,
  };
  const manifestPath = `${directory}/${request.manifest_id}.json`;
  const pointerPath = `${directory}/production.json`;
  const bytes = JSON.stringify(manifest);
  const manifestSha = createHash('sha256').update(bytes).digest('hex');
  const pointer = { schema_version: 1, manifest_id: request.manifest_id, manifest_sha256: manifestSha, target: request.target };
  const blob = (path, body) => ({ type: 'file', path, encoding: 'base64', content: Buffer.from(body).toString('base64') });
  const authorized = { context: 'Owner Authorization', creator: { id: 354864032 }, state: 'success',
    description: 'HIGH_RISK authorized for this exact SHA', target_url: 'https://github.com/djconnect-music-dj/djconnect/actions/runs/13' };
  const run = { repository: { id: 1265889311 }, head_sha: request.candidate_sha, head_branch: 'main', conclusion: 'success' };
  const responses = new Map([
    ['/repositories/1258575431', { id: 1258575431, private: false, default_branch: 'main', full_name: core.slice(7) }],
    [`${core}/branches/main`, { name: 'main', protected: true, commit: { sha: coreHead } }],
    [`${core}/contents/${pointerPath}?ref=${coreHead}`, blob(pointerPath, JSON.stringify(pointer))],
    [`${core}/contents/${manifestPath}?ref=${coreHead}`, blob(manifestPath, bytes)],
    [`${core}/contents/${manifestPath}?ref=${approval}`, blob(manifestPath, bytes)],
    [`${core}/commits?sha=${coreHead}&path=${pointerPath}&per_page=1`, [{ sha: approval }]],
    [`${core}/commits/${approval}/pulls`, [{ merged_at: 'date', merge_commit_sha: approval, head: { sha: prHead },
      base: { ref: 'main', repo: { id: 1258575431 } } }]],
    [`${core}/commits/${prHead}/statuses?per_page=100`, [authorized]],
    [`${core}/actions/runs/13`, { repository: { id: 1258575431 }, actor: { id: 19624891 },
      path: '.github/workflows/owner-authorization.yml', head_branch: 'main', event: 'workflow_dispatch', conclusion: 'success' }],
    [`${website}/actions/runs/11`, { ...run, name: 'Website release artifact', event: 'workflow_run' }],
    [`${website}/actions/runs/12`, { ...run, name: 'Validate', event: 'push' }],
  ]);
  return { responses, manifestSha, read: async path => {
    assert.ok(responses.has(path), `Unexpected API read: ${path}`);
    return responses.get(path);
  } };
}

test('binds immutable authority, manifest bytes and protected artifact producer', async () => {
  const { read, manifestSha } = fixture();
  const actual = await verifyProductionManifest(read, request);
  assert.equal(actual.manifest_core_revision, approval);
  assert.equal(actual.manifest_sha256, manifestSha);
  assert.equal(actual.artifact_run_id, '11');
});

test('rejects a validly formatted but inactive manifest and paths with separators', async () => {
  const { read } = fixture();
  await assert.rejects(verifyProductionManifest(read, { ...request, manifest_id: 'release-obsolete' }), /active production approval/);
  await assert.rejects(verifyProductionManifest(read, { ...request, manifest_id: 'release-x/../production' }), /Invalid website manifest/);
});

test('rejects current bytes that differ from the approved immutable snapshot', async () => {
  const { read, responses } = fixture();
  const file = responses.get(`${core}/contents/${directory}/${request.manifest_id}.json?ref=${coreHead}`);
  file.content = Buffer.from('{}').toString('base64');
  await assert.rejects(verifyProductionManifest(read, request), /bytes differ/);
});

test('rejects a withheld owner decision and an untrusted artifact producer', async () => {
  const { read, responses } = fixture();
  const status = responses.get(`${core}/commits/${prHead}/statuses?per_page=100`)[0];
  status.creator.id = 42;
  await assert.rejects(verifyProductionManifest(read, request), /Missing trusted owner authorization/);
  status.creator.id = 354864032;
  responses.get(`${website}/actions/runs/11`).head_sha = approval;
  await assert.rejects(verifyProductionManifest(read, request), /Invalid protected website run/);
});

test('rejects a revoked approval, mismatched artifact and concurrent Core change', async () => {
  const revoked = fixture({ approval: { state: 'REVOKED' } });
  await assert.rejects(verifyProductionManifest(revoked.read, request), /does not approve/);
  const ordinary = fixture();
  await assert.rejects(verifyProductionManifest(ordinary.read, { ...request, artifact_id: '99' }), /mismatch: artifact_id/);
  let observations = 0;
  const read = async path => {
    const response = await ordinary.read(path);
    if (path === `${core}/branches/main` && ++observations === 2) {
      return { ...response, commit: { sha: approval } };
    }
    return response;
  };
  await assert.rejects(verifyProductionManifest(read, request), /changed during approval verification/);
});
