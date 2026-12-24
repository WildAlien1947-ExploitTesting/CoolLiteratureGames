const blockedPrefixes = [
  "/server.js",
  "/package",
  "/wrangler",
  "/src/",
  "/data/",
  "/node_modules/",
  "/.",
];

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/health") {
      return Response.json({ status: "ok" });
    }

    if (blockedPrefixes.some((prefix) => url.pathname.startsWith(prefix))) {
      return new Response("Not found", { status: 404 });
    }

    return env.ASSETS.fetch(request);
  },
};
