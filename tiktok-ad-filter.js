// TikTok feed ad filter for Shadowrocket / Surge.
// Removes sponsored items (is_ads / ad_info / promote markers) from
// aweme feed JSON responses. Non-JSON or unparsable bodies pass through.

function isAd(item) {
  if (!item || typeof item !== "object") return false;
  if (item.is_ads === true || item.is_ads === 1) return true;
  if (item.is_ad === true || item.is_ad === 1) return true;
  if (item.ad_info && typeof item.ad_info === "object" &&
      Object.keys(item.ad_info).length > 0) return true;
  if (item.promote_tag_info && typeof item.promote_tag_info === "object" &&
      Object.keys(item.promote_tag_info).length > 0) return true;
  if (item.raw_ad_data) return true;
  var aweme = item.aweme || item.aweme_info;
  if (aweme && aweme !== item) return isAd(aweme);
  return false;
}

function walk(node) {
  if (Array.isArray(node)) {
    var kept = [];
    for (var i = 0; i < node.length; i++) {
      if (!isAd(node[i])) kept.push(walk(node[i]));
    }
    return kept;
  }
  if (node && typeof node === "object") {
    for (var key in node) {
      if (Object.prototype.hasOwnProperty.call(node, key)) {
        node[key] = walk(node[key]);
      }
    }
  }
  return node;
}

try {
  var body = $response.body;
  var obj = JSON.parse(body);
  walk(obj);
  $done({ body: JSON.stringify(obj) });
} catch (e) {
  $done({});
}
