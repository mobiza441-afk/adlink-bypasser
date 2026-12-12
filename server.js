
const express = require("express");
const dns = require("node:dns").promises;
const net = require("node:net");
const path = require("node:path");

const app = express();

app.use(express.json({
  limit: "10kb"
}));

app.use(express.static(
  path.join(__dirname, "public")
));

const PORT = process.env.PORT || 3000;

const MAX_REDIRECTS = 10;

const TIMEOUT = 10000;

function isPublicIP(ip) {

  if (net.isIPv4(ip)) {

    const p = ip.split(".").map(Number);

    return !(
      p[0] === 10 ||
      p[0] === 127 ||
      p[0] === 0 ||
      p[0] === 169 && p[1] === 254 ||
      p[0] === 172 &&
        p[1] >= 16 &&
        p[1] <= 31 ||
      p[0] === 192 &&
        p[1] === 168 ||
      p[0] >= 224
    );

  }

  if (net.isIPv6(ip)) {

    const s = ip.toLowerCase();

    return !(
      s === "::1" ||
      s === "::" ||
      s.startsWith("fc") ||
      s.startsWith("fd") ||
      s.startsWith("fe80:") ||
      s.startsWith("::ffff:")
    );

  }

  return false;

}

async function validateURL(value) {

  const url = new URL(value);

  if (
    !["http:", "https:"].includes(url.protocol)
  ) {
    throw new Error("Unsupported protocol");
  }

  if (url.username || url.password) {
    throw new Error("URL credentials forbidden");
  }

  if (
    url.port &&
    !["80", "443"].includes(url.port)
  ) {
    throw new Error("Port not allowed");
  }

  const host = url.hostname;

  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local")
  ) {
    throw new Error("Private host blocked");
  }

  const addresses = await dns.lookup(host, {
    all: true,
    verbatim: true
  });

  if (
    !addresses.length ||
    addresses.some(x => !isPublicIP(x.address))
  ) {
    throw new Error("Blocked destination IP");
  }

  return url;

}

async function resolveRedirect(startURL) {

  let current = await validateURL(startURL);

  const history = [];

  const visited = new Set();

  for (
    let i = 0;
    i <= MAX_REDIRECTS;
    i++
  ) {

    if (visited.has(current.href)) {

      throw new Error(
        "Redirect loop detected"
      );

    }

    visited.add(current.href);

    history.push(current.href);

    const controller = new AbortController();

    const timer = setTimeout(
      () => controller.abort(),
      TIMEOUT
    );

    let response;

    try {

      response = await fetch(current, {

        method: "GET",

        redirect: "manual",

        signal: controller.signal,

        headers: {
          "User-Agent": "AdLinkResolver/1.0",
          "Range": "bytes=0-0"
        }

      });

    } finally {

      clearTimeout(timer);

    }

    const location =
      response.headers.get("location");

    const redirectCodes = [
      301,
      302,
      303,
      307,
      308
    ];

    if (
      redirectCodes.includes(response.status) &&
      location
    ) {

      if (i === MAX_REDIRECTS) {

        throw new Error(
          "Maximum redirects exceeded"
        );

      }

      const next = new URL(location, current);

      current = await validateURL(next.href);

      continue;

    }

    return {
      destination: current.href,
      history
    };

  }

  throw new Error("Unable to resolve URL");

}

app.post("/api/resolve", async (req, res) => {

  try {

    if (
      !req.body ||
      typeof req.body.url !== "string"
    ) {

      return res.status(400).json({
        error: "Missing URL"
      });

    }

    const result = await resolveRedirect(
      req.body.url
    );

    res.json({
      success: true,
      destination: result.destination,
      history: result.history
    });

  } catch (error) {

    res.status(400).json({
      success: false,
      error: error.name === "AbortError"
        ? "Request timeout"
        : error.message
    });

  }

});

app.get("/api/health", (req, res) => {

  res.json({
    status: "online",
    service: "Ad-Link Bypasser"
  });

});

app.listen(PORT, "0.0.0.0", () => {

  console.log(
    `Server running on port ${PORT}`
  );

});
                        
