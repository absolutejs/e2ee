// Package-owned offline checks. Only static call metadata is inspected.
const targets = [
  { from: "@absolutejs/e2ee", name: "defineE2EEProviderManifest" },
];
function inspect(input, { absent, unknown }) {
  function e2ee(r) {
    validate(
      r,
      r.get("packageName"),
      "a provider package name",
      (v) =>
        typeof v === "string" &&
        /^@absolutejs\/e2ee-[a-z0-9]+(?:-[a-z0-9]+)*$/.test(v),
    );
    function set(key, allowed) {
      const items = list(r, 0, key),
        seen = new Set();
      if (items?.length === 0)
        r.errors.add("Supply at least one " + key + " entry");
      for (const entry of items ?? []) {
        const v = entry.literal("$self");
        validate(
          r,
          v,
          "unique supported entries in " + key,
          (x) =>
            typeof x === "string" &&
            !!x.trim() &&
            !seen.has(x) &&
            (!allowed || allowed.includes(x)),
        );
        if (typeof v === "string") seen.add(v);
      }
      return seen;
    }
    set("roles", [
      "envelope",
      "key-custody",
      "messaging",
      "recovery",
      "transport",
    ]);
    set("runtimes", [
      "browser",
      "bun",
      "capacitor-android",
      "capacitor-ios",
      "node",
    ]);
    set("protocols");
    if (!r.call.objectLiteral?.("security")) return;
    const modes = set("security.supportedModes", [
      "managed-recovery",
      "strict-e2ee",
    ]);
    for (const k of [
      "forwardSecrecy",
      "operatorCanDecrypt",
      "postCompromiseSecurity",
      "postQuantum",
    ])
      flag(r, "security." + k, false);
    choice(r, "security.privateKeyProtection", [
      "exportable",
      "non-exportable",
      "provider-managed",
    ]);
    choice(r, "security.assurance", ["audited", "experimental", "reviewed"]);
    if (r.get("security.assurance") === "audited") set("security.auditUrls");
    if (
      modes.has("strict-e2ee") &&
      r.get("security.operatorCanDecrypt") === true
    )
      r.errors.add("Strict E2EE excludes operator decryption");
  }
  function validate(r, v, label, valid) {
    if (v === unknown) r.pending.add(label);
    else if (!valid(v)) r.errors.add("Provide " + label);
  }
  function list(r, index, key = "$self") {
    const items = r.call.argumentMembers?.(index, key, "list");
    if (!items) {
      const label = key === "$self" ? "argument " + (index + 1) : key;
      if (
        r.call.argumentLiteral?.(index, key === "$self" ? undefined : key) ===
          unknown &&
        !r.call.argumentMembers?.(index, key, "registry") &&
        r.call.argumentCallback?.(index) !== true
      )
        r.pending.add(label);
      else r.errors.add("Supply an array for " + label);
    }
    return items;
  }
  function flag(r, key, optional = true) {
    if (optional && r.get(key) === absent) return;
    validate(r, r.get(key), "a boolean " + key, (v) => typeof v === "boolean");
  }
  function choice(r, key, values) {
    validate(
      r,
      r.get(key),
      key + " (" + values.join(", ") + ")",
      (v) => typeof v === "string" && values.includes(v),
    );
  }
  e2ee(input);
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "e2ee diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspect);
  },
};
