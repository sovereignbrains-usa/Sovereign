# Sovereign helper (browser extension)

Takes YouTube's ads out of the page, which a VPN client can't do from the
network: the ads come from the same names as the video, inside TLS.

- `yt-main.js` — in the page's world, before YouTube's scripts:
  - asks for the video without ads: the player params `eAFgAQ` go into the
    request a click sends (`/youtubei/v1/get_watch`'s `playerRequest`, or
    `/player`), edited on its way through `JSON.stringify`; the server answers
    with no ad fields and sends the video at once. A video that comes back
    unplayable is asked for once more without them;
  - removes `adPlacements`/`adSlots`/`playerAds` from player responses and ad
    renderers from the feed, search and the watch page (inline globals,
    `JSON.parse`, `Response.json` of `/youtubei/`) — for whatever still has
    them;
  - removes ad Shorts: an entry of `reel/reel_watch_sequence` (and of the
    first Shorts page) whose `reelWatchEndpoint.adClientParams.isAd` is true.
    Shorts' own requests are not edited.
- `rules.json` — opening a `/watch` page (address bar, link from outside, new
  tab): `pp=eAFgAQ` is added to its address before the request leaves, so the
  page's inline player response comes without ads too. YouTube takes `pp` out
  of the address bar itself.
- `yt-page.js` — an ad that still plays is muted, wound through and skipped;
  the "ad blockers" dialog is removed.
- `yt.css` — ad slots on the page, and any feed card that carries the
  "Реклама" badge (`feed-ad-metadata-view-model`, `ad-badge-view-model`).
- `tt-page.js` - TikTok: the cookie banner (`<tiktok-cookie-banner>`, open shadow root) is answered with its decline button, found by text; a button that does not read as a refusal is never pressed, so the banner is never "accepted" by guess. Checked on a clean Edge profile: `cookie-consent` comes out with every optional category `false`.

Permissions: the content scripts on youtube.com and tiktok.com, and
`declarativeNetRequestWithHostAccess` on youtube.com for the rule above.

**Measured** (10.12.2026, US exit, Edge 158): without the params, the server
held the video back for about the removed ad's length — 7–16 s of a black
player; with them a video starts in 0.5–2 s (6 of 6, average 1.6 s): direct
pages, clicks, `t=`, playlists, live streams, seeking; watch history is kept.
Shorts, scrolled one by one: 3 ads in 25 without the extension, 0 in 25 and
0 in 20 with it, every short played.

Install (Edge/Chrome): `edge://extensions` → Developer mode → Load unpacked →
this folder. The browser writes `_metadata/` into it (the compiled rules; not
in git).
