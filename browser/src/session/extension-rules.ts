// Electron ignores the request blocking rules an extension lists in its manifest, but honours the ones added at
// runtime, so each worker start copies the former into the latter. Ids start high to stay clear of the extension's own.
// A redirect to a page of an extension that is not installed only fails the request, which is what block does.
const COPIED_RULE_ID = 1_000_000;
export const STATIC_RULES_PRELOAD = `if (process.type === "service-worker") {
  require("electron").contextBridge.executeInMainWorld({
    func: async (firstId) => {
      const { runtime, declarativeNetRequest: requests } = globalThis.chrome;
      const rulesets = runtime.getManifest().declarative_net_request?.rule_resources ?? [];
      if (!requests || rulesets.length === 0) return;
      try {
        const addRules = [];
        for (const ruleset of rulesets.filter((entry) => entry.enabled)) {
          const rules = await (await fetch(runtime.getURL(ruleset.path))).json();
          for (const rule of rules) {
            const { regexFilter: regex, isUrlFilterCaseSensitive: isCaseSensitive } = rule.condition;
            if (regex && !(await requests.isRegexSupported({ regex, isCaseSensitive })).isSupported) continue;
            const target = rule.action.redirect?.url;
            const foreign = target?.startsWith("chrome-extension://") && !target.startsWith(runtime.getURL(""));
            addRules.push({ ...rule, id: firstId + addRules.length, action: foreign ? { type: "block" } : rule.action });
          }
        }
        const copied = (await requests.getDynamicRules()).map((rule) => rule.id).filter((id) => id >= firstId);
        await requests.updateDynamicRules({ removeRuleIds: copied, addRules });
      } catch (error) {
        console.error("could not apply the manifest's request rules: " + error.message);
      }
    },
    args: [${COPIED_RULE_ID}],
  });
}`;
