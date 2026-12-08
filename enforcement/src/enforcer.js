import { isIP } from "node:net";

export function buildCommand(action, mode = "simulated-openflow") {
  const ip = action.target?.ip;
  const segment = action.target?.segment || "unknown-segment";
  if (!ip) {
    throw new Error("Containment target IP is required");
  }
  if (typeof ip !== "string" || !isIP(ip) || ip.includes("%")) {
    throw new Error("Invalid containment target IP");
  }
  if (typeof segment !== "string" || !/^[\w.-]{1,80}$/.test(segment)) {
    throw new Error("Invalid containment target segment");
  }

  if (mode === "simulated-iptables") {
    const command = isIP(ip) === 6 ? "ip6tables" : "iptables";
    return `${command} -A INPUT -s ${ip} -j DROP # segment=${segment}`;
  }
  if (mode !== "simulated-openflow") {
    throw new Error("Unsupported enforcement simulation mode");
  }

  return `deny ip host ${ip} any on ${segment}`;
}

