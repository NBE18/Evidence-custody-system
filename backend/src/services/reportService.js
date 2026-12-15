import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import QRCode from "qrcode";
import PDFDocument from "pdfkit";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const LOGO_MARK_PATH = path.resolve(__dirname, "../assets/logo-mark.png");

/**
 * Generates a compact forensic QR verification payload & PNG data URL.
 */
export async function generateEvidenceQr(evidence, latestAnchorHash) {
  const payload = JSON.stringify({
    evidenceId: evidence.id,
    caseNumber: evidence.caseNumber,
    sha256: evidence.sha256,
    anchor: latestAnchorHash,
    collectedAt: evidence.collectedAt,
  });

  const dataUrl = await QRCode.toDataURL(payload, {
    errorCorrectionLevel: "M",
    margin: 1,
    width: 220,
  });
  const pngBuffer = await QRCode.toBuffer(payload, {
    errorCorrectionLevel: "M",
    margin: 1,
    width: 220,
  });

  return { payload, dataUrl, pngBuffer };
}

function formatDate(ms) {
  return new Date(Number(ms)).toISOString().replace("T", " ").replace("Z", " UTC");
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

/**
 * Produces an official ISO/IEC 27037 Chain-of-Custody PDF Certificate
 * containing cryptographic hashes, QR label, live verification status,
 * full chronological custody chain, and anchored hash proof.
 */
export async function buildCustodyReportPdf({
  evidence,
  logs,
  latestAnchor,
  verification,
  generatedBy,
}) {
  const { pngBuffer } = await generateEvidenceQr(
    evidence,
    latestAnchor?.entryHash ?? null
  );

  return new Promise((resolve, reject) => {
    const doc = new PDFDocument({ size: "A4", margin: 45, bufferPages: true });
    const chunks = [];
    doc.on("data", (c) => chunks.push(c));
    doc.on("end", () => resolve(Buffer.concat(chunks)));
    doc.on("error", reject);

    // Header banner with Republic of Cameroon DECCS emblem
    doc.rect(45, 40, 505, 68).fill("#0f172a");
    const hasLogo = fs.existsSync(LOGO_MARK_PATH);
    const textLeft = hasLogo ? 108 : 58;
    if (hasLogo) {
      doc.image(LOGO_MARK_PATH, 55, 50, { fit: [44, 48] });
    }
    doc
      .fillColor("#ffffff")
      .font("Helvetica-Bold")
      .fontSize(14)
      .text("DIGITAL EVIDENCE CHAIN OF CUSTODY CERTIFICATE", textLeft, 53);
    doc
      .font("Helvetica")
      .fontSize(8.5)
      .fillColor("#cbd5e1")
      .text(
        "Republic of Cameroon · ISO/IEC 27037 & Law No. 2010/012 on Cybersecurity and Cybercriminality",
        textLeft,
        73
      )
      .text(
        `Generated: ${formatDate(Date.now())}  |  Requested by: ${generatedBy.fullName} (${generatedBy.role})`,
        textLeft,
        87
      );

    // QR Code top-right below header
    doc.image(pngBuffer, 445, 118, { width: 100 });

    // Integrity banner
    const intact = verification.overallValid;
    doc
      .rect(45, 120, 388, 34)
      .fill(intact ? "#dcfce7" : "#fee2e2");
    doc
      .fillColor(intact ? "#166534" : "#991b1b")
      .font("Helvetica-Bold")
      .fontSize(11)
      .text(
        intact
          ? "INTEGRITY STATUS: VERIFIED INTACT (FILE + HASH CHAIN + ANCHOR)"
          : `INTEGRITY ALERT: TAMPERING DETECTED (${verification.summary})`,
        55,
        132
      );

    // Case & Evidence Metadata
    let y = 165;
    const row = (label, value) => {
      doc.fillColor("#475569").font("Helvetica-Bold").fontSize(9).text(label, 45, y, { width: 120 });
      doc.fillColor("#0f172a").font("Helvetica").fontSize(9).text(String(value ?? "—"), 170, y, { width: 265 });
      y += 15;
    };

    row("Evidence ID:", evidence.id);
    row("Case Number:", `${evidence.caseNumber} — ${evidence.caseTitle}`);
    if (evidence.caseCitedArticles?.length > 0) {
      const citationsText = evidence.caseCitedArticles
        .map((a) => a.short_citation || `${a.law_name} (${a.article_number})`)
        .join("; ");
      row("Cited Cameroon Laws:", citationsText);
    }
    row("Original Filename:", `${evidence.originalFilename} (${formatBytes(evidence.sizeBytes)})`);
    row("Description:", evidence.description);
    row("Collected By:", evidence.collectedByName);
    row("Collection Time:", formatDate(evidence.collectedAt));
    row("Collection Place:", evidence.collectionPlace);
    row("Collection Method:", evidence.collectionMethod);
    if (evidence.deviceInfo) row("Source Device:", evidence.deviceInfo);
    row("Current Custodian:", `${evidence.currentHolderName} (${evidence.currentHolderRole})`);
    row("Current Status:", evidence.status);

    y = Math.max(y + 8, 232);

    // Cryptographic Fingerprints Box
    doc.rect(45, y, 505, 76).fillAndStroke("#f8fafc", "#cbd5e1");
    doc.fillColor("#0f172a").font("Helvetica-Bold").fontSize(10).text("CRYPTOGRAPHIC FINGERPRINTS & ANCHOR", 55, y + 8);
    doc.font("Courier").fontSize(7.8).fillColor("#1e293b");
    doc.text(`Original SHA-256 : ${evidence.sha256}`, 55, y + 25);
    doc.text(`Original MD5     : ${evidence.md5 || "N/A"}`, 55, y + 38);
    doc.text(`Vault AES-GCM SHA: ${evidence.encryptedSha256}`, 55, y + 51);
    doc.text(`Latest Chain Hash: ${latestAnchor?.entryHash || "N/A"}`, 55, y + 64);

    y += 92;

    // Chronological Chain of Custody Log
    doc.fillColor("#0f172a").font("Helvetica-Bold").fontSize(11).text(
      `CHRONOLOGICAL CHAIN OF CUSTODY (${logs.length} SEALED ENTRIES)`,
      45,
      y
    );
    y += 18;

    logs.forEach((entry, idx) => {
      if (y > 700) {
        doc.addPage();
        y = 45;
      }

      doc.rect(45, y, 505, 62).fillAndStroke("#ffffff", "#e2e8f0");
      doc
        .fillColor("#0f172a")
        .font("Helvetica-Bold")
        .fontSize(9)
        .text(
          `#${idx + 1} [${entry.action}]  —  ${formatDate(entry.timestampMs)}`,
          53,
          y + 6
        );
      doc
        .font("Helvetica")
        .fontSize(8.5)
        .fillColor("#334155")
        .text(`Actor: ${entry.userName || entry.userId} (${entry.userRole || "USER"})`, 53, y + 19);

      let parsedDetails = entry.details;
      try {
        const obj = JSON.parse(entry.details);
        parsedDetails = Object.entries(obj)
          .filter(([k, v]) => v !== null && v !== "" && k !== "encryptedSha256")
          .map(([k, v]) => `${k}: ${String(v).length > 36 ? String(v).slice(0, 24) + "..." : v}`)
          .join(" | ");
      } catch {
        // keep raw text
      }

      doc
        .font("Helvetica")
        .fontSize(8)
        .fillColor("#475569")
        .text(`Details: ${parsedDetails || "—"}`, 53, y + 31, { width: 488, lineBreak: false });

      doc
        .font("Courier")
        .fontSize(7)
        .fillColor("#64748b")
        .text(
          `prev: ${entry.prevHash.slice(0, 24)}...   entry_hmac: ${entry.entryHash.slice(0, 24)}...`,
          53,
          y + 46
        );

      y += 68;
    });

    // Physical signature block for court submission
    if (y > 690) {
      doc.addPage();
      y = 55;
    } else {
      y += 16;
    }

    doc.moveTo(45, y + 35).lineTo(240, y + 35).stroke("#94a3b8");
    doc.moveTo(310, y + 35).lineTo(505, y + 35).stroke("#94a3b8");
    doc.font("Helvetica").fontSize(8.5).fillColor("#475569");
    doc.text("Releasing Custodian Signature & Date", 45, y + 40);
    doc.text("Receiving Officer / Court Registrar Signature & Date", 310, y + 40);

    doc.end();
  });
}
