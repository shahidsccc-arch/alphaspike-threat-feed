# alphaspike-threat-feed

Aggregated public threat activity for the AlphaSpike globe, refreshed every 30 minutes by GitHub Actions and served from GitHub Pages as `threats.json`.

- **AlienVault OTX:** the 50 most recent subscribed pulses, counted by the countries each pulse names as targeted.
- **Cloudflare Radar:** the last 24 hours of layer 3 and layer 7 attack traffic between locations, and the layer 3 attack vectors. Every value is a share of the attack traffic Cloudflare observed, never a count. A location is where traffic came from, not who sent it.

The file holds aggregated public data only: no keys, no raw indicators, no IP addresses.

```
{ updated, sources: {
    otx: { ok, pulses, countries: [{ name, count }] },
    cloudflare: { ok, window: "24h", pairs: [{ origin, target, share, layer }], vectors: [{ name, share }] } } }
```

If one source fails, the other is still published and the failed one is marked `ok: false`. If both fail, nothing is published and the previous file stays up.

Keys live in the repository's Actions secrets (`OTX_API_KEY`, `CLOUDFLARE_API_TOKEN`). The workflow publishes with the Pages artifact, so runs make no commits. Its last step re-enables the workflow through the API so the schedule is not switched off after 60 days without activity.

The website also builds this feed itself on its own server and uses this file as a backup. The schedule here stays in place for that purpose.
