import { useT } from "../i18n";

const formats = ["JSON", "Claude Code", "Cursor", "VS Code", "Codex"] as const;
export type AgentFormat = typeof formats[number];

export function FormatPicker({ value, change, disabled }: {
  value: AgentFormat; change: (format: AgentFormat) => void; disabled?: boolean;
}) {
  const t = useT();
  return <label className="agent-format">
    {t("agent.format")}
    <select className="input" value={value} disabled={disabled}
      onChange={e => change(e.target.value as AgentFormat)}>
      {formats.map(name => <option key={name} value={name}>
        {name === "JSON" ? "mcpServers · JSON" : name === "Codex" ? "Codex · config.toml" : name === "Claude Code" ? "Claude Code · .mcp.json" : name === "Cursor" ? "Cursor · .cursor/mcp.json" : "VS Code · mcp.json"}
      </option>)}
    </select>
  </label>;
}

// Only transform the operator's local stdio entry, never interpolate shell text.
export function formatConfig(json: string, mode: AgentFormat) {
  if (mode === "JSON" || mode === "Claude Code" || mode === "Cursor") return json;
  const {command, args} = JSON.parse(json).mcpServers.hometower;
  if (typeof command !== "string" || !Array.isArray(args) || !args.every(s => typeof s === "string"))
    throw new Error("Invalid stdio configuration");
  if (mode === "VS Code")
    return JSON.stringify({servers:{hometower:{type:"stdio", command, args}}}, null, 2);
  // JSON string quoting is compatible with TOML basic strings after escaping DEL.
  const literal = (s: string) => JSON.stringify(s).replaceAll(String.fromCharCode(127), "\\u007f");
  return ["[mcp_servers.hometower]", "command = " + literal(command),
    "args = [" + args.map(literal).join(", ") + "]"].join("\n");
}
