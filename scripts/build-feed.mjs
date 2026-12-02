// Builds public/threats.json for the AlphaSpike threat globe.
// Sources: AlienVault OTX (pulses by targeted country) and Cloudflare Radar (attack traffic between locations).
// The file holds aggregated public data only: no keys, no raw indicators, no IP addresses.
// Keys come from the environment (Actions secrets) and are never printed. Errors log a status, never a response body.
import { mkdir, writeFile } from 'node:fs/promises'

const OTX_KEY = process.env.OTX_API_KEY
const CF_TOKEN = process.env.CLOUDFLARE_API_TOKEN
const CF = 'https://api.cloudflare.com/client/v4/radar/attacks'

// Source names to the map's Natural Earth short names. The first block matches app/api/threat-feed/route.ts on the website.
const ALIAS = {
  'United States': 'United States of America',
  'Russian Federation': 'Russia',
  'Korea, Republic of': 'South Korea',
  "Korea, Democratic People's Republic of": 'North Korea',
  'Iran, Islamic Republic of': 'Iran',
  'Viet Nam': 'Vietnam',
  'Taiwan, Province of China': 'Taiwan',
  'Syrian Arab Republic': 'Syria',
  "Lao People's Democratic Republic": 'Laos',
  'Congo, The Democratic Republic of the': 'Dem. Rep. Congo',
  'Tanzania, United Republic of': 'Tanzania',
  'Bolivia, Plurinational State of': 'Bolivia',
  'Venezuela, Bolivarian Republic of': 'Venezuela',
  'Moldova, Republic of': 'Moldova',
  'Palestine, State of': 'Palestine',
  'Palestinian Territory, Occupied': 'Palestine',
  'Brunei Darussalam': 'Brunei',
  'Czech Republic': 'Czechia',
  'Türkiye': 'Turkey',
  'Bosnia and Herzegovina': 'Bosnia and Herz.',
  'North Macedonia': 'Macedonia',
  'Macedonia, The Former Yugoslav Republic of': 'Macedonia',
  'Dominican Republic': 'Dominican Rep.',
  'Central African Republic': 'Central African Rep.',
  'South Sudan': 'S. Sudan',
  'Eswatini': 'eSwatini',
  'Macau': 'Macao',
  // Extra spellings seen in Cloudflare Radar.
  'Korea': 'South Korea',
  'Republic of Korea': 'South Korea',
  'Iran (Islamic Republic of)': 'Iran',
  'Democratic Republic of the Congo': 'Dem. Rep. Congo',
  'Republic of Moldova': 'Moldova',
  'United Republic of Tanzania': 'Tanzania',
  'Lao PDR': 'Laos',
  'Turkiye': 'Turkey',
  'Czech Republic (Czechia)': 'Czechia',
}
const place = (raw) => { const n = String(raw ?? '').trim(); return ALIAS[n] ?? n }
const share = (v) => Math.round(Number(v) * 1000) / 1000

// One retry, because OTX is sometimes slow to answer.
async function getJson(url, headers, ms = 20000) {
  for (let attempt = 1; ; attempt++) {
    try {
      const res = await fetch(url, { headers, signal: AbortSignal.timeout(ms) })
      if (!res.ok) throw new Error('status ' + res.status)
      return await res.json()
    } catch (err) {
      if (attempt >= 2) throw err
    }
  }
}

// OTX: the 50 most recent subscribed pulses, tallied by the countries each one names as targeted.
async function otx() {
  if (!OTX_KEY) throw new Error('OTX_API_KEY is not set')
  const data = await getJson('https://otx.alienvault.com/api/v1/pulses/subscribed?limit=50', { 'X-OTX-API-KEY': OTX_KEY }, 75000)
  const pulses = Array.isArray(data.results) ? data.results : []
  const tally = new Map()
  for (const pulse of pulses) {
    for (const raw of new Set(pulse.targeted_countries ?? [])) {
      const name = place(raw)
      if (name) tally.set(name, (tally.get(name) ?? 0) + 1)
    }
  }
  const countries = [...tally].map(([name, count]) => ({ name, count })).sort((a, b) => b.count - a.count || a.name.localeCompare(b.name))
  return { ok: true, pulses: pulses.length, countries }
}

// Cloudflare Radar, last 24 hours. Every value is a share (per cent) of the attack traffic Cloudflare observed
// on that layer. Shares are published as they are and never turned into counts.
//   GET /radar/attacks/layer3/top/attacks and /radar/attacks/layer7/top/attacks: origin-to-target location pairs
//   GET /radar/attacks/layer3/summary/VECTOR: layer 3 attack vectors (the older /summary/vector is deprecated)
async function cloudflare() {
  if (!CF_TOKEN) throw new Error('CLOUDFLARE_API_TOKEN is not set')
  const auth = { Authorization: 'Bearer ' + CF_TOKEN }
  const top = async (layer) => {
    const data = await getJson(`${CF}/layer${layer}/top/attacks?dateRange=1d&limit=25&format=json`, auth)
    return (data?.result?.top_0 ?? [])
      .filter((r) => r.originCountryName && r.targetCountryName && Number.isFinite(Number(r.value)))
      .map((r) => ({ origin: place(r.originCountryName), target: place(r.targetCountryName), share: share(r.value), layer }))
  }
  const vectors = async () => {
    let data
    try { data = await getJson(`${CF}/layer3/summary/VECTOR?dateRange=1d&format=json`, auth) }
    catch { data = await getJson(`${CF}/layer3/summary/vector?dateRange=1d&format=json`, auth) }
    return Object.entries(data?.result?.summary_0 ?? {})
      .filter(([, v]) => Number.isFinite(Number(v)))
      .map(([name, v]) => ({ name, share: share(v) }))
      .sort((a, b) => b.share - a.share)
  }
  const [l3, l7, vec] = await Promise.allSettled([top(3), top(7), vectors()])
  for (const [label, r] of [['layer 3 pairs', l3], ['layer 7 pairs', l7], ['layer 3 vectors', vec]]) {
    if (r.status === 'rejected') console.warn(`Cloudflare ${label} failed: ${r.reason?.message ?? 'error'}`)
  }
  const pairs = [...(l3.status === 'fulfilled' ? l3.value : []), ...(l7.status === 'fulfilled' ? l7.value : [])].sort((a, b) => b.share - a.share)
  if (!pairs.length) throw new Error('no attack pairs returned')
  return { ok: true, window: '24h', pairs, vectors: vec.status === 'fulfilled' ? vec.value : [] }
}

const settle = async (name, job, empty) => {
  try { const out = await job(); console.log(`${name}: ok`); return out }
  catch (err) { console.warn(`${name}: failed (${err?.message ?? 'error'})`); return { ok: false, ...empty } }
}

const sources = {
  otx: await settle('otx', otx, { pulses: 0, countries: [] }),
  cloudflare: await settle('cloudflare', cloudflare, { window: '24h', pairs: [], vectors: [] }),
}
// With both sources down, publish nothing: the last good file stays up and the globe pauses once it is two hours old.
if (!sources.otx.ok && !sources.cloudflare.ok) {
  console.error('Both sources failed; keeping the previous feed.')
  process.exit(1)
}

const feed = { updated: new Date().toISOString(), sources }
await mkdir('public', { recursive: true })
await writeFile('public/threats.json', JSON.stringify(feed))
await writeFile('public/index.html', '<!doctype html><meta charset="utf-8"><title>AlphaSpike threat feed</title><p>Aggregated public threat data for the AlphaSpike globe: <a href="threats.json">threats.json</a>. Sources: AlienVault OTX and Cloudflare Radar.</p>')
console.log(`Wrote public/threats.json: ${sources.otx.countries.length} OTX countries, ${sources.cloudflare.pairs.length} Cloudflare pairs, ${sources.cloudflare.vectors.length} vectors.`)
