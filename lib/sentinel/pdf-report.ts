export interface ServerPdfReportInput {
  workspaceName: string;
  workspaceSlug: string;
  environment: string;
  generatedAtIso: string;
  thresholds: {
    cpuWarningPct: number;
    memoryWarningPct: number;
    latencyWarningMs: number;
    errorRateWarningPct: number;
    autonomousSelfHeal: boolean;
  };
  kpis: {
    servicesCount: number;
    healthyCount: number;
    avgAvailabilityPct: number;
    avgLatencyMs: number;
    activeIncidentsCount: number;
    resolvedIncidentsCount: number;
    verifiedRecoveriesCount: number;
    avgMttrSeconds: number;
  };
  services: Array<{
    name: string;
    tier: string;
    status: string;
    endpointUrl: string | null;
    availability: number;
    latencyMs: number;
    cpuPct: number | null;
    memoryPct: number | null;
    errorRatePct: number;
    activeVersion: string;
  }>;
  dependencies: Array<{
    sourceName: string;
    targetName: string;
    dependencyType: string;
    criticality: string;
  }>;
  incidents: Array<{
    incidentCode: string;
    serviceName: string;
    title: string;
    severity: string;
    status: string;
    mttrSeconds: number | null;
    rootCause: string | null;
    actionTaken: string | null;
    adaptionScore: number | null;
    adaptionVerdict: string | null;
    adaptionModel: string | null;
    adaptionCritique: string | null;
  }>;
  benchmark: {
    datasetSize: number;
    precisionPct: number;
    recallPct: number;
    f1Pct: number;
    tp: number;
    tn: number;
    fp: number;
    fn: number;
  };
}

function sanitizePdfText(raw: string): string {
  return raw
    .replace(/[\u2014\u2013]/g, "-")
    .replace(/[\u2192\u2794]/g, "->")
    .replace(/[\u2190]/g, "<-")
    .replace(/[\u2022\u00b7]/g, "*")
    .replace(/[^\x20-\x7E]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function escapePdfString(text: string): string {
  return text
    .replaceAll("\\", "\\\\")
    .replaceAll("(", "\\(")
    .replaceAll(")", "\\)");
}

function wrapText(text: string, maxChars: number): string[] {
  const clean = sanitizePdfText(text);
  if (!clean) return [""];
  const words = clean.split(" ");
  const lines: string[] = [];
  let current = "";
  for (const word of words) {
    if (!current) {
      current = word.length > maxChars ? word.slice(0, maxChars) : word;
    } else if (current.length + 1 + word.length <= maxChars) {
      current += ` ${word}`;
    } else {
      lines.push(current);
      current = word.length > maxChars ? word.slice(0, maxChars) : word;
    }
  }
  if (current) lines.push(current);
  return lines;
}

/**
 * Generates a standards-compliant multi-page PDF 1.4 Technical Server & Operations Report
 * in pure TypeScript with zero native binary dependencies.
 */
export function buildTechnicalServerReportPdf(
  input: ServerPdfReportInput,
): Uint8Array {
  const pageWidth = 612;
  const pageHeight = 792;
  const marginX = 46;
  const topY = 742;
  const bottomY = 58;

  const pages: string[][] = [[]];
  let currentPageIdx = 0;
  let cursorY = topY;

  const pushCmd = (cmd: string) => {
    pages[currentPageIdx].push(cmd);
  };

  const startNewPage = () => {
    pages.push([]);
    currentPageIdx += 1;
    cursorY = topY;
  };

  const ensureSpace = (neededPt: number) => {
    if (cursorY - neededPt < bottomY) {
      startNewPage();
    }
  };

  const drawTextLine = (params: {
    text: string;
    x?: number;
    y?: number;
    font?: "F1" | "F2" | "F3";
    size?: number;
    rgb?: [number, number, number];
  }) => {
    const x = params.x ?? marginX;
    const y = params.y ?? cursorY;
    const font = params.font ?? "F1";
    const size = params.size ?? 9.5;
    const [r, g, b] = params.rgb ?? [0.12, 0.14, 0.2];
    const safe = escapePdfString(sanitizePdfText(params.text));
    pushCmd(
      `BT /${font} ${size} Tf ${r.toFixed(3)} ${g.toFixed(3)} ${b.toFixed(3)} rg 1 0 0 1 ${x} ${y} Tm (${safe}) Tj ET`,
    );
  };

  const drawRule = (y: number, gray = 0.82) => {
    pushCmd(
      `${gray.toFixed(2)} G 0.7 w ${marginX} ${y} m ${pageWidth - marginX} ${y} l S`,
    );
  };

  const drawSectionTitle = (title: string) => {
    ensureSpace(34);
    cursorY -= 8;
    drawTextLine({
      text: title,
      font: "F2",
      size: 11.5,
      rgb: [0.28, 0.19, 0.56],
    });
    cursorY -= 6;
    drawRule(cursorY, 0.78);
    cursorY -= 14;
  };

  const drawWrappedParagraph = (
    text: string,
    opts?: { indent?: number; size?: number; font?: "F1" | "F2" | "F3"; rgb?: [number, number, number] },
  ) => {
    const indent = opts?.indent ?? 0;
    const size = opts?.size ?? 9;
    const approxChars = Math.floor((pageWidth - marginX * 2 - indent) / (size * 0.52));
    const lines = wrapText(text, Math.max(40, approxChars));
    for (const line of lines) {
      ensureSpace(14);
      drawTextLine({
        text: line,
        x: marginX + indent,
        size,
        font: opts?.font ?? "F1",
        rgb: opts?.rgb ?? [0.16, 0.18, 0.24],
      });
      cursorY -= size + 4;
    }
  };

  // Top Header Banner on Page 1
  pushCmd(`0.09 0.08 0.15 rg ${marginX} 704 ${pageWidth - marginX * 2} 54 re f`);
  drawTextLine({
    text: "PROJECT SENTINEL - TECHNICAL SERVER & OPERATIONS REPORT",
    x: marginX + 14,
    y: 738,
    font: "F2",
    size: 12.5,
    rgb: [1, 1, 1],
  });
  drawTextLine({
    text: `Workspace: ${input.workspaceName} (${input.workspaceSlug}) | Env: ${input.environment.toUpperCase()} | Generated: ${input.generatedAtIso.replace("T", " ").slice(0, 19)} UTC`,
    x: marginX + 14,
    y: 718,
    font: "F1",
    size: 8.5,
    rgb: [0.78, 0.76, 0.92],
  });
  cursorY = 684;

  // Section 1: Fleet Health & SLA Summary
  drawSectionTitle("1. FLEET HEALTH & AUTONOMOUS OPERATIONS SUMMARY");
  drawWrappedParagraph(
    `Services Monitored: ${input.kpis.servicesCount} (${input.kpis.healthyCount} healthy) | Fleet Availability: ${input.kpis.avgAvailabilityPct}% | Avg Latency: ${input.kpis.avgLatencyMs} ms`,
    { font: "F2", size: 9.5 },
  );
  drawWrappedParagraph(
    `Active Incidents: ${input.kpis.activeIncidentsCount} | Resolved Incidents: ${input.kpis.resolvedIncidentsCount} | Verified Recoveries: ${input.kpis.verifiedRecoveriesCount} | Mean Time To Recovery (MTTR): ${input.kpis.avgMttrSeconds > 0 ? `${input.kpis.avgMttrSeconds}s` : "N/A"}`,
    { size: 9 },
  );
  drawWrappedParagraph(
    `SLO Thresholds: CPU ${input.thresholds.cpuWarningPct}% | Memory ${input.thresholds.memoryWarningPct}% | Latency ${input.thresholds.latencyWarningMs} ms | Error Rate ${input.thresholds.errorRateWarningPct}% | Autonomous 30s Self-Heal: ${input.thresholds.autonomousSelfHeal ? "ENABLED" : "MANUAL ONLY"}`,
    { size: 8.8, font: "F3", rgb: [0.25, 0.27, 0.34] },
  );

  // Section 2: Anomaly Detection Benchmark & AI Quality
  drawSectionTitle("2. ANOMALY ENGINE & AI RELIABILITY BENCHMARK");
  drawWrappedParagraph(
    `Evaluated across ${input.benchmark.datasetSize} operational test scenarios -> Precision: ${input.benchmark.precisionPct.toFixed(1)}% | Recall: ${input.benchmark.recallPct.toFixed(1)}% | F1 Score: ${input.benchmark.f1Pct.toFixed(1)}%`,
    { font: "F2", size: 9.2 },
  );
  drawWrappedParagraph(
    `Detection Counts -> True Positives (real issues caught): ${input.benchmark.tp} | True Negatives (noise ignored): ${input.benchmark.tn} | False Positives: ${input.benchmark.fp} | False Negatives: ${input.benchmark.fn}`,
    { size: 9 },
  );

  // Section 3: Monitored Services & Topology Dependencies
  drawSectionTitle("3. MONITORED INFRASTRUCTURE & SERVICE TOPOLOGY");
  if (input.services.length === 0) {
    drawWrappedParagraph("No services registered in this workspace.");
  } else {
    for (const s of input.services) {
      const cpuStr = s.cpuPct === null ? "Agent N/A" : `${Math.round(s.cpuPct)}%`;
      const memStr = s.memoryPct === null ? "Agent N/A" : `${Math.round(s.memoryPct)}%`;
      drawWrappedParagraph(
        `* ${s.name} [${s.tier.toUpperCase()} | ${s.status.toUpperCase()}] - Avail: ${s.availability}% | Latency: ${Math.round(s.latencyMs)} ms | CPU: ${cpuStr} | Mem: ${memStr} | Err: ${s.errorRatePct}% | Release: ${s.activeVersion}`,
        { font: "F2", size: 9 },
      );
      if (s.endpointUrl) {
        drawWrappedParagraph(`Endpoint: ${s.endpointUrl}`, {
          indent: 12,
          size: 8.2,
          font: "F3",
          rgb: [0.35, 0.37, 0.44],
        });
      }
    }
  }

  if (input.dependencies.length > 0) {
    cursorY -= 4;
    drawWrappedParagraph("Mapped Topology Call Paths:", { font: "F2", size: 9 });
    for (const dep of input.dependencies) {
      drawWrappedParagraph(
        `- ${dep.sourceName} -> ${dep.targetName} (${dep.dependencyType}, criticality: ${dep.criticality})`,
        { indent: 10, size: 8.5, font: "F3" },
      );
    }
  }

  // Section 4: Recent Incidents, Root Causes & Adaption AI Quality Audits
  drawSectionTitle("4. INCIDENT HISTORY, ROOT CAUSES & ADAPTION AI AUDITS");
  if (input.incidents.length === 0) {
    drawWrappedParagraph("No incidents recorded in this workspace.");
  } else {
    for (const inc of input.incidents.slice(0, 12)) {
      ensureSpace(46);
      drawWrappedParagraph(
        `${inc.incidentCode} [${inc.status}] (${inc.severity.toUpperCase()}) - ${inc.serviceName}: ${inc.title}${inc.mttrSeconds ? ` | MTTR: ${inc.mttrSeconds}s` : ""}`,
        { font: "F2", size: 9.2 },
      );
      if (inc.rootCause) {
        drawWrappedParagraph(`AI Diagnosis: ${inc.rootCause}`, {
          indent: 10,
          size: 8.6,
        });
      }
      if (inc.actionTaken) {
        drawWrappedParagraph(`Recovery Executed: ${inc.actionTaken}`, {
          indent: 10,
          size: 8.6,
          font: "F3",
        });
      }
      if (inc.adaptionScore !== null) {
        drawWrappedParagraph(
          `Adaption AI Judge (${inc.adaptionModel || "judge"}): ${inc.adaptionVerdict ?? "PASS"} (${inc.adaptionScore}/100) - ${inc.adaptionCritique ?? ""}`,
          { indent: 10, size: 8.4, rgb: [0.22, 0.3, 0.25] },
        );
      }
      cursorY -= 4;
    }
  }

  // Add clean footer to every page
  const totalPages = pages.length;
  pages.forEach((_, idx) => {
    currentPageIdx = idx;
    drawRule(42, 0.85);
    drawTextLine({
      text: "Project Sentinel Autonomous Operations Platform | Evidence-Grounded Telemetry, Gemini RCA & Adaption Labs Safety Judge",
      x: marginX,
      y: 28,
      font: "F1",
      size: 7.5,
      rgb: [0.42, 0.44, 0.5],
    });
    drawTextLine({
      text: `Page ${idx + 1} of ${totalPages}`,
      x: pageWidth - marginX - 48,
      y: 28,
      font: "F2",
      size: 7.8,
      rgb: [0.35, 0.37, 0.44],
    });
  });

  // Assemble valid PDF 1.4 document with exact byte offsets
  const objects: string[] = [];
  const addObj = (body: string): number => {
    objects.push(body);
    return objects.length;
  };

  // Obj 1: Catalog (placeholder updated after Pages id known)
  addObj("");
  // Obj 2: Pages (placeholder)
  addObj("");
  // Obj 3-5: Standard Helvetica, Helvetica-Bold, Courier fonts
  const f1Id = addObj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>");
  const f2Id = addObj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>");
  const f3Id = addObj("<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>");

  const pageObjIds: number[] = [];
  for (const cmds of pages) {
    const streamData = cmds.join("\n");
    const streamLen = Buffer.byteLength(streamData, "latin1");
    const contentId = addObj(
      `<< /Length ${streamLen} >>\nstream\n${streamData}\nendstream`,
    );
    const pageId = addObj(
      `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${pageWidth} ${pageHeight}] /Resources << /Font << /F1 ${f1Id} 0 R /F2 ${f2Id} 0 R /F3 ${f3Id} 0 R >> >> /Contents ${contentId} 0 R >>`,
    );
    pageObjIds.push(pageId);
  }

  objects[0] = "<< /Type /Catalog /Pages 2 0 R >>";
  objects[1] = `<< /Type /Pages /Count ${pageObjIds.length} /Kids [${pageObjIds.map((id) => `${id} 0 R`).join(" ")}] >>`;

  const chunks: string[] = ["%PDF-1.4\n"];
  let byteOffset = Buffer.byteLength(chunks[0], "latin1");
  const offsets: number[] = [0];

  objects.forEach((objBody, idx) => {
    offsets.push(byteOffset);
    const entry = `${idx + 1} 0 obj\n${objBody}\nendobj\n`;
    chunks.push(entry);
    byteOffset += Buffer.byteLength(entry, "latin1");
  });

  const xrefStart = byteOffset;
  chunks.push(`xref\n0 ${objects.length + 1}\n`);
  chunks.push("0000000000 65535 f \n");
  for (let i = 1; i < offsets.length; i++) {
    chunks.push(`${String(offsets[i]).padStart(10, "0")} 00000 n \n`);
  }
  chunks.push(
    `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefStart}\n%%EOF\n`,
  );

  return new Uint8Array(Buffer.from(chunks.join(""), "latin1"));
}
