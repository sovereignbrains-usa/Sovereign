// Sovereign helper, YouTube: runs in the page's own world before YouTube's
// scripts and takes the ads out of what the player and the feed are given.
//
// The network can't do this: the ads come from the same names as the video
// (googlevideo.com, youtube.com/youtubei), inside TLS. Here they are plain
// fields of JSON: the player's "adPlacements"/"adSlots"/"playerAds", and ad
// renderers among the items of the feed, search and the watch page.
//
// Three ways that JSON reaches the page, all covered:
//  - inline <script>: `var ytInitialPlayerResponse = {...}`, ytInitialData -
//    an accessor on window catches the assignment;
//  - JSON.parse of a response's text (and of the embed's player vars);
//  - Response.prototype.json of /youtubei/ requests.
// Ads stitched into the video itself on the server (SSAI) are not fields and
// stay; yt-page.js winds those it can see through.
//
// Taking the fields out alone hides the ad but not its time: the server holds
// the video's bytes back for about the ad's length all the same (15.11.2026:
// a 20 s ad, start at ~19 s; 10.12.2026, US exit: 7-16 s of a black player).
// So the video is asked for with the player params "eAFgAQ" (what uBlock
// Origin's quick fixes send too): with them the server sends a response with
// no ad fields at all and the bytes at once - start in about 1-2 s. A click
// inside the site asks through /youtubei/v1/get_watch (or /player): the body
// is edited on its way through JSON.stringify. Opening a /watch page is the
// page's own HTML with the response inline: rules.json adds pp=eAFgAQ to its
// address before it leaves the browser, and the server reads them from there.
// A video that won't play with them is asked for once more without.
(() => {
  'use strict';

  // Fields of a player response that schedule ads.
  const AD_FIELDS = ['adPlacements', 'adSlots', 'playerAds'];

  // The player params that ask for the video without ads; rules.json has the
  // same value for a page's address.
  const NO_ADS = 'eAFgAQ';

  // Renderers that are an ad: an item that is (or wraps as its content) one
  // of these is dropped from its list.
  const AD_RENDERERS = new Set([
    'adSlotRenderer',
    'displayAdRenderer',
    'promotedSparklesWebRenderer',
    'promotedSparklesTextSearchRenderer',
    'promotedVideoRenderer',
    'compactPromotedVideoRenderer',
    'searchPyvRenderer',
    'bannerPromoRenderer',
    'statementBannerRenderer',
    'brandVideoShelfRenderer',
    'brandVideoSingletonRenderer',
    'inFeedAdLayoutRenderer',
    'adsEngagementPanelContentRenderer',
    'actionCompanionAdRenderer',
    'companionAdRenderer',
  ]);

  // A cheap look at the raw text before walking a parsed object: most of what
  // the page parses is small and has none of these.
  const MARK = /"(?:adPlacements|adSlots|playerAds|isAd|adSlotRenderer|displayAdRenderer|promoted\w*Renderer|searchPyvRenderer|bannerPromoRenderer|statementBannerRenderer|brandVideo\w*Renderer|inFeedAdLayoutRenderer|adsEngagementPanelContentRenderer|\w*CompanionAdRenderer|companionAdRenderer)"/;

  const hasOwn = Object.prototype.hasOwnProperty;
  const isObject = (v) => v !== null && typeof v === 'object';

  // A Shorts entry that is an ad: an item of reel_watch_sequence's `entries`
  // (and of the first Shorts page's) whose reelWatchEndpoint says isAd.
  function isShortsAd(item) {
    const end = isObject(item.command) && item.command.reelWatchEndpoint;
    return isObject(end) && isObject(end.adClientParams) && end.adClientParams.isAd === true;
  }

  // Is this list item an ad: an ad renderer itself, or a one-key wrapper
  // (richItemRenderer, richSectionRenderer, engagementPanelSectionListRenderer)
  // whose content is one - two wrappers deep at most; or an ad among Shorts.
  function isAd(item) {
    if (isObject(item) && isShortsAd(item)) return true;
    let v = item;
    for (let depth = 0; depth < 3; depth++) {
      if (!isObject(v) || Array.isArray(v)) return false;
      for (const key in v) {
        if (AD_RENDERERS.has(key)) return true;
      }
      const keys = Object.keys(v);
      if (keys.length !== 1) return false;
      const inner = v[keys[0]];
      v = isObject(inner) ? inner.content : undefined;
    }
    return false;
  }

  // Takes the ads out of a parsed tree in place; how many it took.
  function clean(node, depth) {
    if (!isObject(node) || depth > 64) return 0;
    let cut = 0;
    if (Array.isArray(node)) {
      for (let i = node.length - 1; i >= 0; i--) {
        if (isAd(node[i])) {
          node.splice(i, 1);
          cut++;
        } else {
          cut += clean(node[i], depth + 1);
        }
      }
      return cut;
    }
    for (const field of AD_FIELDS) {
      if (hasOwn.call(node, field)) {
        delete node[field];
        cut++;
      }
    }
    for (const key in node) {
      if (hasOwn.call(node, key)) cut += clean(node[key], depth + 1);
    }
    return cut;
  }

  const safeClean = (v) => {
    try {
      return clean(v, 0);
    } catch (_) {
      return 0;  // never break the page over an ad
    }
  };

  // Video ids that didn't play with NO_ADS: asked for without from then on.
  const plain = new Set();
  let asked = '';  // the last id a request asked for with NO_ADS

  // A request body on its way out. A WEB client's get_watch carries the
  // player's request as playerRequest beside watchNextRequest; /player's own
  // body is the one with attestationRequest. Shorts (reel_item_watch, and a
  // /player without attestationRequest), embeds (WEB_EMBEDDED_PLAYER), Music
  // and the mobile site stay as they are.
  function askNoAds(body) {
    if (!isObject(body) || !isObject(body.context)) return;
    const client = body.context.client;
    if (!isObject(client) || client.clientName !== 'WEB') return;
    const req = isObject(body.playerRequest) && isObject(body.watchNextRequest) ? body.playerRequest
      : hasOwn.call(body, 'attestationRequest') ? body : null;
    if (!req) return;
    const id = typeof req.videoId === 'string' ? req.videoId : '';
    if (plain.has(id)) return;
    req.params = NO_ADS;
    asked = id;
  }

  // Is this id the page's own, opened with NO_ADS in its address (rules.json).
  function pageAsked(id) {
    try {
      const q = new URLSearchParams(location.search);
      return q.get('v') === id && q.get('pp') === NO_ADS;
    } catch (_) {
      return false;
    }
  }

  // Once the player is up, it asks for the video again - the request goes
  // out without NO_ADS now, the id being in `plain`.
  function askAgain(id) {
    let tries = 0;
    const timer = setInterval(() => {
      const p = document.getElementById('movie_player');
      if (p && typeof p.loadVideoById === 'function') {
        clearInterval(timer);
        try {
          p.loadVideoById(id);
        } catch (_) {
          // the player's own error stays on screen
        }
      } else if (++tries > 80) {
        clearInterval(timer);
      }
    }, 250);
  }

  // A player response that came back (alone, as get_watch's playerResponse,
  // or in get_watch's list). A video that won't play and was asked for with
  // NO_ADS is asked for once more without: if YouTube ever stops playing
  // what's asked for so, the video plays all the same, with its ads cut out.
  const BAD = new Set(['UNPLAYABLE', 'ERROR']);
  function checkPlayable(v) {
    for (const item of Array.isArray(v) ? v : [v]) {
      if (!isObject(item)) continue;
      const pr = isObject(item.playerResponse) ? item.playerResponse : item;
      const status = isObject(pr.playabilityStatus) ? pr.playabilityStatus.status : '';
      if (!BAD.has(status)) continue;
      const id = (isObject(pr.videoDetails) && pr.videoDetails.videoId) || asked;
      if (!id || plain.has(id) || (id !== asked && !pageAsked(id))) continue;
      plain.add(id);
      askAgain(id);
    }
  }

  const look = (v) => {
    try {
      checkPlayable(v);
    } catch (_) {
      // a response not shaped as expected: nothing to do
    }
    safeClean(v);
  };

  // The inline globals: the setter cleans before anyone reads them. A `var`
  // declaration of a name that already is a property of window doesn't
  // redefine it - the assignment goes through the setter.
  for (const name of ['ytInitialPlayerResponse', 'ytInitialData', 'playerResponse']) {
    let value;
    try {
      Object.defineProperty(window, name, {
        configurable: true,
        enumerable: true,
        get() {
          return value;
        },
        set(v) {
          look(v);
          value = v;
        },
      });
    } catch (_) {
      // already defined by someone else: the hooks below still see responses
    }
  }

  // A Proxy keeps the native function's identity for what YouTube checks
  // (typeof, name, length; toString says native code).
  JSON.stringify = new Proxy(JSON.stringify, {
    apply(target, self, args) {
      try {
        askNoAds(args[0]);
      } catch (_) {
        // the body goes out as it was
      }
      return Reflect.apply(target, self, args);
    },
  });

  JSON.parse = new Proxy(JSON.parse, {
    apply(target, self, args) {
      const out = Reflect.apply(target, self, args);
      const text = args[0];
      if (isObject(out) && typeof text === 'string') {
        if (text.includes('"playabilityStatus"')) {
          try {
            checkPlayable(out);
          } catch (_) {
            // as in look()
          }
        }
        if (MARK.test(text)) safeClean(out);
      }
      return out;
    },
  });

  Response.prototype.json = new Proxy(Response.prototype.json, {
    apply(target, self, args) {
      const pending = Reflect.apply(target, self, args);
      let url = '';
      try {
        url = self.url || '';
      } catch (_) {
        return pending;
      }
      if (!url.includes('/youtubei/')) return pending;
      return pending.then((v) => {
        look(v);
        return v;
      });
    },
  });
})();
