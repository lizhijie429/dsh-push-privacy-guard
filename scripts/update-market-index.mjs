#!/usr/bin/env node
/**
 * Regenerate the plugin market index (format 1) served from the repository.
 *
 * The index installs from npm, so **publish first, then regenerate**:
 *
 *   npm publish
 *   npm run market:index
 *   git add market && git commit -m "chore: refresh market index"
 *
 * Publishing before the index is safe; the reverse is not, so this script
 * refuses to advertise a `package.json` version the registry does not serve
 * unless `MARKET_INDEX_ALLOW_UNPUBLISHED=1` is set. It lists every published,
 * non-deprecated version that declares `dsh.bundle`, with the `engines.dsh` of
 * that published manifest.
 */

import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)))
const MARKET = join(ROOT, 'market')
const REPO_URL = 'https://github.com/lizhijie429/dsh-push-privacy-guard'
const INDEX_URL = 'https://raw.githubusercontent.com/lizhijie429/dsh-push-privacy-guard/main/market/index.json'
const REGISTRY = 'https://registry.npmjs.org'

const warnings = []
const warn = message => {
  warnings.push(message)
  console.warn(`warning: ${message}`)
}

/** GET JSON with a timeout; throws on a non-2xx response or unparsable body. */
async function fetchJson(url, { timeoutMs = 15000 } = {}) {
  const response = await fetch(url, {
    // The registry sits behind a CDN that can keep serving the previous
    // packument for several minutes after a publish, so never take a cached one.
    cache: 'no-store',
    headers: { 'cache-control': 'no-cache' },
    signal: AbortSignal.timeout(timeoutMs),
  })
  if (!response.ok) throw new Error(`${response.status} ${response.statusText} for ${url}`)
  return response.json()
}

/** Descending SemVer order; a prerelease sorts below its release. */
function compareVersions(a, b) {
  const parse = value => {
    const [core, ...pre] = String(value).split('-')
    return { core: core.split('.').map(part => Number.parseInt(part, 10) || 0), pre: pre.join('-') }
  }
  const left = parse(a)
  const right = parse(b)
  for (let index = 0; index < 3; index += 1) {
    const diff = (right.core[index] ?? 0) - (left.core[index] ?? 0)
    if (diff !== 0) return diff
  }
  if (left.pre === right.pre) return 0
  if (left.pre === '') return -1
  if (right.pre === '') return 1
  return left.pre < right.pre ? 1 : -1
}

const manifest = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'))
const enginesDsh = manifest.engines?.dsh
if (typeof enginesDsh !== 'string' || enginesDsh.trim() === '') {
  throw new Error('package.json must declare engines.dsh')
}
if (manifest.dsh?.bundle?.patch === undefined) {
  throw new Error('package.json must declare dsh.bundle.patch for market installation')
}

const packument = await fetchJson(`${REGISTRY}/${manifest.name.replace('/', '%2f')}?ts=${Date.now()}`)
const published = Object.entries(packument.versions ?? {})
  .filter(([, value]) => value?.dsh?.bundle?.patch !== undefined && value.deprecated === undefined)
  .map(([version, value]) => {
    const seconds = Math.floor(Date.parse(packument.time?.[version] ?? '') / 1000)
    return {
      version,
      publishTimestamp: Number.isFinite(seconds) ? seconds : 0,
      source: { type: 'npm' },
      engines: { dsh: typeof value.engines?.dsh === 'string' ? value.engines.dsh : enginesDsh },
    }
  })
  .sort((left, right) => compareVersions(left.version, right.version))

if (published.length === 0) {
  throw new Error(`${manifest.name} has no published, non-deprecated version that declares dsh.bundle`)
}
if (!published.some(entry => entry.version === manifest.version) && process.env.MARKET_INDEX_ALLOW_UNPUBLISHED !== '1') {
  throw new Error(
    `package.json version ${manifest.version} is not published on npm; publish it first ` +
      `(or set MARKET_INDEX_ALLOW_UNPUBLISHED=1 to advertise it anyway)`,
  )
}

const index = {
  format: 1,
  title: {
    en: 'DSH Privacy Guard',
    zh: 'DSH 提交推送隐私检查',
  },
  description: {
    en: 'Community plugin index for dsh-push-privacy-guard. Every listed version is published on npm.',
    zh: 'dsh-push-privacy-guard 的社区插件索引；列出的每个版本都已发布到 npm。',
  },
  metadata: {},
  plugins: [
    {
      name: manifest.name,
      title: {
        en: 'Push Privacy Guard',
        zh: '提交推送隐私检查',
      },
      description: {
        en: 'Checks git commit and push for local paths, user information, API keys and secrets before upload; blocks unapproved content, asks the user through the DSH approval UI, and keeps approved items in a manageable whitelist.',
        zh: '提交/推送前扫描本地路径、用户信息、API Key、私钥等敏感信息；未授权内容不会上传，命中时通过 DSH 审批面板请求一次性授权，授权项进入可管理的白名单。',
      },
      icon: `${REPO_URL}/raw/main/icon.svg`,
      author: 'lizhijie429',
      homepage: `${REPO_URL}#readme`,
      repository: { url: REPO_URL },
      metadata: {
        keywords: manifest.keywords ?? [],
      },
      versions: published,
    },
  ],
}

mkdirSync(MARKET, { recursive: true })
copyFileSync(join(ROOT, 'icon.svg'), join(MARKET, 'icon.svg'))
writeFileSync(join(MARKET, 'index.json'), `${JSON.stringify(index, null, 2)}\n`, 'utf8')

console.log(`wrote market/index.json (${manifest.name} @ ${published.map(entry => entry.version).join(', ')})`)
if (warnings.length > 0) console.log(`${warnings.length} warning(s)`)
console.log(`serve it from ${INDEX_URL}`)
