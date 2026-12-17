import { createHash } from 'node:crypto';
import { appendFile, readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const coreId = 1258575431;
const websiteId = 1265889311;
const ownerId = 19624891;
const authorizationAppId = 354864032;
const coreRepository = 'djconnect-music-dj/djconnect';
const websiteRepository = 'djconnect-music-dj/djconnect-website';
const directory = 'docs/release/website-manifests';
const activePath = `${directory}/production.json`;
const target = 'cloudflare_pages_production';
const sha = /^[0-9a-f]{40}$/;
const digest = /^[0-9a-f]{64}$/;
const number = /^[1-9][0-9]*$/;

function requireMatch(condition, reason) {
  if (!condition) throw new Error(reason);
}

export async function verifyProductionManifest(read, request) {
  const { manifest_id: manifestId } = request;
  requireMatch(typeof manifestId === 'string' && /^release-[a-zA-Z0-9][a-zA-Z0-9._-]{0,110}$/.test(manifestId),
    'Invalid website manifest identifier');
  for (const [field, pattern] of Object.entries({
    candidate_sha: sha, artifact_id: number, artifact_sha256: digest, platform_version: /^[0-9]+\.[0-9]+$/,
  })) {
    requireMatch(typeof request[field] === 'string' && pattern.test(request[field]), `Invalid ${field}`);
  }
  requireMatch(request.target === target && request.release_profile === 'INTERNAL_RELEASE', 'Invalid release target or profile');

  const core = await read(`/repositories/${coreId}`);
  requireMatch(core.id === coreId && core.full_name === coreRepository && core.private === false && core.default_branch === 'main',
    'Unexpected Core repository');
  const root = `/repos/${coreRepository}`;
  const branch = await read(`${root}/branches/main`);
  const revision = branch.commit?.sha;
  requireMatch(branch.name === 'main' && branch.protected === true && sha.test(revision ?? ''),
    'Canonical Core main is unavailable or unprotected');

  const manifestPath = `${directory}/${manifestId}.json`;
  async function bytesAt(path, ref) {
    const file = await read(`${root}/contents/${path}?ref=${ref}`);
    requireMatch(file.type === 'file' && file.path === path && file.encoding === 'base64' && typeof file.content === 'string',
      'Invalid registry file');
    return Buffer.from(file.content, 'base64');
  }
  const pointer = JSON.parse(await bytesAt(activePath, revision));
  requireMatch(pointer.schema_version === 1 && pointer.target === target && pointer.manifest_id === manifestId &&
    digest.test(pointer.manifest_sha256 ?? ''), 'The requested manifest is not the active production approval');

  const history = await read(`${root}/commits?sha=${revision}&path=${activePath}&per_page=1`);
  const approvalRevision = history[0]?.sha;
  requireMatch(sha.test(approvalRevision ?? ''), 'Active approval has no immutable publication commit');
  const available = await read(`${root}/commits/${approvalRevision}/pulls`);
  const merged = available.filter(pr => pr.merged_at && pr.merge_commit_sha === approvalRevision &&
    pr.base?.repo?.id === coreId && pr.base?.ref === 'main');
  requireMatch(merged.length === 1 && sha.test(merged[0].head?.sha ?? ''),
    'Active approval did not come from one protected Core pull request');

  const statuses = await read(`${root}/commits/${merged[0].head.sha}/statuses?per_page=100`);
  const authorization = statuses.find(item => item.context === 'Owner Authorization');
  const authorizationRun = authorization?.target_url?.match(
    /^https:\/\/github\.com\/djconnect-music-dj\/djconnect\/actions\/runs\/([1-9][0-9]*)$/,
  )?.[1];
  requireMatch(authorization?.state === 'success' && authorization.creator?.id === authorizationAppId &&
    authorization.description === 'HIGH_RISK authorized for this exact SHA' && authorizationRun,
    'Missing trusted owner authorization for the approval pull request');
  const run = await read(`${root}/actions/runs/${authorizationRun}`);
  requireMatch(run.repository?.id === coreId && run.path === '.github/workflows/owner-authorization.yml' &&
    run.actor?.id === ownerId && run.event === 'workflow_dispatch' && run.head_branch === 'main' &&
    run.conclusion === 'success', 'Invalid owner authorization workflow run');

  const [current, approved] = await Promise.all([bytesAt(manifestPath, revision), bytesAt(manifestPath, approvalRevision)]);
  const manifestDigest = createHash('sha256').update(current).digest('hex');
  requireMatch(current.equals(approved) && manifestDigest === pointer.manifest_sha256,
    'Manifest bytes differ from the protected owner approval');
  const manifest = JSON.parse(current);
  for (const field of ['manifest_id', 'candidate_sha', 'artifact_id', 'artifact_sha256', 'target', 'platform_version', 'release_profile']) {
    requireMatch(manifest[field] === request[field], `Approved manifest mismatch: ${field}`);
  }
  requireMatch(manifest.schema_version === 1 && manifest.kind === 'platform_release_operational_manifest' &&
    manifest.status === 'APPROVED_TARGET_DEPLOYMENT_OPERATIONAL' && manifest.approval?.state === 'APPROVED' &&
    manifest.action === 'deployment' && manifest.execution_mode === 'execute' && manifest.repository === websiteRepository &&
    Array.isArray(manifest.required_targets) && manifest.required_targets.length === 1 &&
    manifest.required_targets[0]?.target === target && manifest.required_targets[0].required === true &&
    ['artifact_run', 'validation_run'].every(field => typeof manifest[field] === 'string' && number.test(manifest[field])),
    'Manifest does not approve the required release and target');
  const rollback = manifest.production_rollback;
  requireMatch(rollback?.branch === 'main' && sha.test(rollback.commit ?? '') &&
    /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(rollback.deployment_id ?? ''),
    'Missing approved production rollback identity');

  const website = `/repos/${websiteRepository}`;
  const [artifactRun, validationRun] = await Promise.all([
    read(`${website}/actions/runs/${manifest.artifact_run}`),
    read(`${website}/actions/runs/${manifest.validation_run}`),
  ]);
  for (const [entry, name, event] of [[artifactRun, 'Website release artifact', 'workflow_run'], [validationRun, 'Validate', 'push']]) {
    requireMatch(entry.repository?.id === websiteId && entry.name === name && entry.event === event &&
      entry.head_sha === request.candidate_sha && entry.head_branch === 'main' && entry.conclusion === 'success',
      `Invalid protected website run: ${name}`);
  }
  const currentBranch = await read(`${root}/branches/main`);
  requireMatch(currentBranch.protected === true && currentBranch.commit?.sha === revision,
    'Canonical Core main changed during approval verification');
  return {
    manifest_core_revision: approvalRevision, manifest_sha256: manifestDigest, artifact_run_id: manifest.artifact_run,
    rollback_deployment_id: rollback.deployment_id, rollback_commit: rollback.commit,
  };
}

async function main() {
  const request = Object.fromEntries(
    ['manifest_id', 'candidate_sha', 'artifact_id', 'artifact_sha256', 'target', 'platform_version', 'release_profile']
      .map(field => [field, process.env[field.toUpperCase()]]),
  );
  async function read(path) {
    const response = await fetch(`https://api.github.com${path}`, {
      headers: { Accept: 'application/vnd.github+json', Authorization: `Bearer ${process.env.GH_TOKEN}` },
      redirect: 'error',
      signal: AbortSignal.timeout(15_000),
    });
    requireMatch(response.ok, `GitHub registry or release evidence unavailable (HTTP ${response.status})`);
    return response.json();
  }
  requireMatch(process.env.GITHUB_REF === 'refs/heads/main' && process.env.GITHUB_REPOSITORY === websiteRepository,
    'Website release control must run from canonical main');
  const evidence = await verifyProductionManifest(read, request);
  const localEvidence = process.argv[2] ? JSON.parse(await readFile(process.argv[2], 'utf8')) : null;
  if (process.argv[3] === 'rollback') {
    const deployment = localEvidence?.deployment;
    requireMatch(localEvidence?.project === 'djconnect' && deployment?.branch === 'main' &&
      deployment.environment === 'production' && deployment.status === 'success' &&
      deployment.id === evidence.rollback_deployment_id && deployment.commit_hash === evidence.rollback_commit,
      'Live production is not the approved rollback deployment');
  } else if (localEvidence) {
    for (const field of ['manifest_core_revision', 'manifest_sha256']) {
      requireMatch(localEvidence[field] === evidence[field], `Deployment approval changed: ${field}`);
    }
  }
  await appendFile(process.env.GITHUB_OUTPUT, Object.entries(evidence).map(([field, value]) => `${field}=${value}\n`).join(''));
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  await main().catch(error => {
    console.error(`Production approval rejected: ${error.message}`);
    process.exitCode = 1;
  });
}
