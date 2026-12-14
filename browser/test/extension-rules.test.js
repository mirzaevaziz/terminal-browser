const test = require("node:test");
const assert = require("node:assert/strict");
const vm = require("node:vm");

const { STATIC_RULES_PRELOAD } = require("../dist/session/extension-rules");

const OWN = "chrome-extension://own/";

async function copyRules(files, existing) {
  const updates = [];
  const chrome = {
    runtime: {
      getURL: (file) => OWN + file,
      getManifest: () => ({
        declarative_net_request: {
          rule_resources: Object.keys(files).map((path) => ({ path, enabled: !path.startsWith("off") })),
        },
      }),
    },
    declarativeNetRequest: {
      isRegexSupported: async ({ regex }) => ({ isSupported: regex !== "too big" }),
      getDynamicRules: async () => existing.map((id) => ({ id })),
      updateDynamicRules: async (update) => updates.push(update),
    },
  };
  let done;
  const context = vm.createContext({
    chrome,
    console,
    process: { type: "service-worker" },
    fetch: async (url) => ({ json: async () => files[url.slice(OWN.length)] }),
    require: () => ({ contextBridge: { executeInMainWorld: ({ func, args }) => (done = func(...args)) } }),
  });
  vm.runInContext(STATIC_RULES_PRELOAD, context);
  await done;
  return JSON.parse(JSON.stringify(updates));
}

test("enabled manifest rules replace the copies of the last start and leave the extension's own rules alone", async () => {
  const block = { type: "block" };
  const toOwnPage = { type: "redirect", redirect: { url: `${OWN}blocked.html` } };
  const toOtherExtension = { type: "redirect", redirect: { url: "chrome-extension://other/blocked.html" } };
  const updates = await copyRules(
    {
      "ads.json": [
        { id: 1, action: block, condition: { urlFilter: "||ads^" } },
        { id: 2, action: block, condition: { regexFilter: "too big" } },
      ],
      "sites.json": [
        { id: 1, action: toOwnPage, condition: { urlFilter: "||own^" } },
        { id: 2, action: toOtherExtension, condition: { urlFilter: "||other^" } },
      ],
      "off.json": [{ id: 1, action: block, condition: { urlFilter: "||off^" } }],
    },
    [7, 1_000_000, 1_000_001],
  );
  assert.deepEqual(updates, [
    {
      removeRuleIds: [1_000_000, 1_000_001],
      addRules: [
        { id: 1_000_000, action: block, condition: { urlFilter: "||ads^" } },
        { id: 1_000_001, action: toOwnPage, condition: { urlFilter: "||own^" } },
        { id: 1_000_002, action: block, condition: { urlFilter: "||other^" } },
      ],
    },
  ]);
});
