export function decide(detection, config) {
  const confidence = Number(detection.confidence || 0);
  const labels = detection.labels || [];
  const target = {
    ip: detection.src_ip,
    segment: detection.segment
  };

  if (confidence >= config.reviewThreshold && config.reviewOnlySources?.includes(target.ip)) {
    return {
      action: "review",
      target,
      reason: "Source is configured for analyst review before containment"
    };
  }

  if (confidence >= config.autoContainThreshold && labels.length > 0) {
    return {
      action: "contain",
      target,
      reason: "High-confidence anomaly crossed auto-containment threshold"
    };
  }

  if (confidence >= config.reviewThreshold) {
    return {
      action: "review",
      target,
      reason: "Medium-confidence anomaly queued for analyst review"
    };
  }

  return {
    action: "observe",
    target,
    reason: "Below review threshold; retained for baseline and audit"
  };
}

export function loadPolicyConfig(env = process.env) {
  const config = {
    autoContainThreshold: Number(env.AUTO_CONTAIN_THRESHOLD || 0.9),
    reviewThreshold: Number(env.REVIEW_THRESHOLD || 0.6),
    failureMode: env.FAILURE_MODE || "fail-open",
    reviewOnlySources: (env.REVIEW_ONLY_SOURCES || "").split(",").map((ip) => ip.trim()).filter(Boolean)
  };
  if (!Number.isFinite(config.reviewThreshold) || !Number.isFinite(config.autoContainThreshold) ||
      config.reviewThreshold < 0 || config.autoContainThreshold > 1 ||
      config.reviewThreshold >= config.autoContainThreshold) {
    throw new Error("Thresholds must satisfy 0 <= review < auto-contain <= 1");
  }
  if (!["fail-open", "fail-closed"].includes(config.failureMode)) {
    throw new Error("FAILURE_MODE must be fail-open or fail-closed");
  }
  return config;
}

