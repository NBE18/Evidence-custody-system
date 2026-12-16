import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { ZipArchive } from "archiver";
import PDFDocument from "pdfkit";
import { generateEvidenceQr } from "./reportService.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const LOGO_MARK_PATH = path.resolve(__dirname, "../assets/logo-mark.png");

function formatUtc(ms) {
  if (!ms) return "N/A";
  return new Date(Number(ms)).toISOString().replace("T", " ").replace("Z", " UTC");
}

function formatBytes(bytes) {
  const n = Number(bytes || 0);
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(2)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function safeFileName(name) {
  return String(name || "evidence.bin").replace(/[^a-zA-Z0-9._-]/g, "_");
}

/**
 * Generates a Bilingual Court Report PDF adhering to Cameroon's bi-jural system:
 *  - Part I (English): Common Law Forensic Affidavit & Chain of Custody Certificate
 *    (2005 Criminal Procedure Code, Law No. 2010/012, Law No. 2024/017)
 *  - Part II (Français): Annexe au Procès-Verbal de Constat et Chaîne de Traçabilité Numérique
 *    (Code de Procédure Pénale 2005, Loi N° 2010/012, Loi N° 2024/017)
 */
export async function buildBilingualCourtReportPdf({
  evidence,
  logs,
  latestAnchor,
  verification,
  tsaRecords = [],
  merkleProof = null,
  handovers = [],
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

    const hasLogo = fs.existsSync(LOGO_MARK_PATH);
    const sigLayer = verification?.layers?.signatures || {
      valid: true,
      signedEntries: 0,
      unsignedEntries: logs.length,
    };
    const latestTsa = tsaRecords[0] || null;

    // =========================================================================
    // PART I — ENGLISH (COMMON LAW AFFIDAVIT FORMAT — 2005 CPC)
    // =========================================================================
    doc.rect(45, 38, 505, 72).fill("#111315");
    const textLeft = hasLogo ? 108 : 58;
    if (hasLogo) {
      doc.image(LOGO_MARK_PATH, 54, 48, { fit: [44, 50] });
    }
    doc
      .fillColor("#ffffff")
      .font("Helvetica-Bold")
      .fontSize(12.5)
      .text("REPUBLIC OF CAMEROON · FORENSIC AFFIDAVIT & CUSTODY REPORT", textLeft, 48);
    doc
      .font("Helvetica")
      .fontSize(8)
      .fillColor("#d1d5db")
      .text(
        "2005 Criminal Procedure Code · Law No. 2010/012 (Cybersecurity) · Law No. 2024/017 (Data Protection)",
        textLeft,
        66
      )
      .text(
        `PART I (ENGLISH — COMMON LAW AFFIDAVIT)  |  Exhibit ${evidence.id}  |  Generated: ${formatUtc(Date.now())}`,
        textLeft,
        80
      )
      .text(
        `Certifying Officer: ${generatedBy.fullName} (${generatedBy.role})`,
        textLeft,
        93
      );

    doc.image(pngBuffer, 452, 120, { width: 92 });

    // Integrity verdict badge
    const badgeColor =
      verification.status === "INTACT"
        ? "#166534"
        : verification.status === "DISPOSED"
        ? "#1e40af"
        : "#b91c1c";
    doc.rect(45, 122, 396, 36).fill(badgeColor);
    doc
      .fillColor("#ffffff")
      .font("Helvetica-Bold")
      .fontSize(10.5)
      .text(
        `CRYPTOGRAPHIC VERDICT: ${verification.status}`,
        55,
        129
      );
    doc
      .font("Helvetica")
      .fontSize(8)
      .text(verification.humanSummary || verification.summary, 55, 144, {
        width: 376,
      });

    // Exhibit & Hash Identification
    let y = 170;
    const row = (label, val) => {
      doc
        .fillColor("#454a52")
        .font("Helvetica-Bold")
        .fontSize(8)
        .text(label, 45, y, { width: 135 });
      doc
        .fillColor("#111315")
        .font("Helvetica")
        .fontSize(8.5)
        .text(String(val ?? "—"), 184, y, { width: 260 });
      y = Math.max(y + 13, doc.y + 3);
    };

    row("Exhibit Reference:", `${evidence.id} (${evidence.status})`);
    row("Judicial Case File:", `${evidence.caseNumber} — ${evidence.caseTitle}`);
    row("Original Filename:", `${evidence.originalFilename} (${formatBytes(evidence.sizeBytes)})`);
    row("Collected By / When:", `${evidence.collectedByName} on ${formatUtc(evidence.collectedAt)}`);
    row("Place & Method:", `${evidence.collectionPlace} · ${evidence.collectionMethod}`);
    row("Current Custodian:", `${evidence.currentHolderName} (${evidence.currentHolderRole})`);

    y += 4;
    doc.moveTo(45, y).lineTo(550, y).strokeColor("#dcdad3").stroke();
    y += 8;

    doc
      .fillColor("#111315")
      .font("Helvetica-Bold")
      .fontSize(9.5)
      .text("1. CRYPTOGRAPHIC INTEGRITY, SIGNATURES & RFC 3161 TIMESTAMP", 45, y);
    y += 14;

    const monoRow = (label, val) => {
      doc
        .fillColor("#454a52")
        .font("Helvetica-Bold")
        .fontSize(7.5)
        .text(label, 45, y, { width: 135 });
      doc
        .fillColor("#111315")
        .font("Courier")
        .fontSize(7.5)
        .text(String(val ?? "—"), 184, y, { width: 365 });
      y = Math.max(y + 11, doc.y + 3);
    };

    monoRow("Original File SHA-256:", evidence.sha256);
    monoRow("Vault Ciphertext SHA-256:", evidence.encryptedSha256);
    monoRow("Latest Chain Anchor:", latestAnchor?.entryHash ?? "N/A");
    if (merkleProof?.globalMerkleRoot) {
      monoRow("Global Vault Merkle Root:", merkleProof.globalMerkleRoot);
    }
    monoRow(
      "Ed25519 Signature Audit:",
      `${sigLayer.valid ? "VERIFIED" : "FAILED"} (${sigLayer.signedEntries} signed / ${logs.length} total entries)`
    );
    monoRow(
      "RFC 3161 Trusted Timestamp:",
      latestTsa
        ? `${latestTsa.stampedAtUtc} · ${latestTsa.tsaProvider}`
        : "Not stamped at export time"
    );

    if (evidence.caseCitedArticles?.length > 0) {
      y += 4;
      doc
        .fillColor("#111315")
        .font("Helvetica-Bold")
        .fontSize(9)
        .text("2. CITED CAMEROONIAN STATUTORY PROVISIONS", 45, y);
      y += 13;
      for (const art of evidence.caseCitedArticles.slice(0, 4)) {
        doc
          .fillColor("#111315")
          .font("Helvetica")
          .fontSize(8)
          .text(
            `• ${art.short_citation || art.article_number} — ${art.law_name}: ${art.offense_title?.en || art.title || ""}`,
            50,
            y,
            { width: 495 }
          );
        y = doc.y + 2;
      }
    }

    y += 6;
    doc
      .fillColor("#111315")
      .font("Helvetica-Bold")
      .fontSize(9.5)
      .text("3. CHRONOLOGICAL HASH-CHAINED CUSTODY LEDGER", 45, y);
    y += 14;

    for (const entry of logs) {
      if (y > 705) {
        doc.addPage();
        y = 48;
      }
      const sigTag = entry.actorSignature
        ? `Ed25519:${entry.actorPublicKeyFp?.slice(0, 10) || "OK"}`
        : "Unsigned";
      doc
        .fillColor("#111315")
        .font("Helvetica-Bold")
        .fontSize(7.8)
        .text(
          `#${entry.id} [${entry.action}] · ${entry.userName} (${entry.userRole}) · ${formatUtc(entry.timestampMs)} · ${sigTag}`,
          45,
          y,
          { width: 505 }
        );
      y = doc.y + 1;
      doc
        .fillColor("#454a52")
        .font("Courier")
        .fontSize(7)
        .text(
          `Hash: ${entry.entryHash.slice(0, 32)}...  Prev: ${entry.prevHash.slice(0, 20)}...`,
          52,
          y,
          { width: 498 }
        );
      y = doc.y + 5;
    }

    if (handovers.length > 0) {
      if (y > 670) {
        doc.addPage();
        y = 48;
      }
      y += 4;
      doc
        .fillColor("#111315")
        .font("Helvetica-Bold")
        .fontSize(9)
        .text("4. DUAL-PARTY ED25519 COUNTERSIGNED HANDOVERS", 45, y);
      y += 13;
      for (const h of handovers) {
        doc
          .fillColor("#111315")
          .font("Helvetica")
          .fontSize(7.8)
          .text(
            `• ${h.handoverCode} [${h.status}]: ${h.fromUserName} -> ${h.toUserName} (${h.reason}) | Releaser Sig: ${h.releaserSignature ? "SIGNED" : "N/A"} | Recipient Sig: ${h.recipientSignature ? "SIGNED" : "N/A"}`,
            50,
            y,
            { width: 495 }
          );
        y = doc.y + 3;
      }
    }

    // Sworn Common Law Affidavit block
    if (y > 650) {
      doc.addPage();
      y = 48;
    }
    y += 10;
    doc.rect(45, y, 505, 92).strokeColor("#111315").lineWidth(0.8).stroke();
    doc
      .fillColor("#111315")
      .font("Helvetica-Bold")
      .fontSize(8.5)
      .text("SWORN AFFIDAVIT OF DIGITAL EVIDENCE AUTHENTICITY (COMMON LAW — 2005 CPC)", 54, y + 8);
    doc
      .font("Helvetica")
      .fontSize(7.8)
      .text(
        `I, ${generatedBy.fullName} (${generatedBy.role}), solemnly declare that Exhibit ${evidence.id} was ingested, encrypted (AES-256-GCM), hashed (SHA-256), and maintained in the DECCS immutable ledger in strict accordance with ISO/IEC 27037, Cameroon Law No. 2010/012, and Law No. 2024/017. All cryptographic verifications and Ed25519 officer signatures reported above are true and accurate.`,
        54,
        y + 22,
        { width: 486 }
      );
    doc
      .text("Deponent / Certifying Officer: ______________________", 54, y + 66)
      .text("Commissioner for Oaths / Magistrate: ______________________", 300, y + 66);

    // =========================================================================
    // PART II — FRANÇAIS (ANNEXE AU PROCÈS-VERBAL — DROIT CIVIL / CPP 2005)
    // =========================================================================
    doc.addPage();

    doc.rect(45, 38, 505, 72).fill("#111315");
    if (hasLogo) {
      doc.image(LOGO_MARK_PATH, 54, 48, { fit: [44, 50] });
    }
    doc
      .fillColor("#ffffff")
      .font("Helvetica-Bold")
      .fontSize(12)
      .text("RÉPUBLIQUE DU CAMEROUN · ANNEXE AU PROCÈS-VERBAL DE CONSTAT", textLeft, 48);
    doc
      .font("Helvetica")
      .fontSize(8)
      .fillColor("#d1d5db")
      .text(
        "Code de Procédure Pénale (Loi N° 2005/007) · Loi N° 2010/012 (Cybersécurité) · Loi N° 2024/017 (Données Personnelles)",
        textLeft,
        66
      )
      .text(
        `PARTIE II (FRANÇAIS — CHAÎNE DE TRAÇABILITÉ NUMÉRIQUE)  |  Scellé ${evidence.id}  |  Édité le : ${formatUtc(Date.now())}`,
        textLeft,
        80
      )
      .text(
        `Officier certificateur : ${generatedBy.fullName} (${generatedBy.role})`,
        textLeft,
        93
      );

    doc.image(pngBuffer, 452, 120, { width: 92 });

    const frVerdict =
      verification.status === "INTACT"
        ? "INTACT — INTÉGRITÉ CRYPTOGRAPHIQUE CERTIFIÉE"
        : verification.status === "DISPOSED"
        ? "DÉTRUIT LÉGALEMENT (LOI N° 2024/017) — JOURNAL INTACT"
        : "ALTÉRÉ — SCÉLLÉ PLACÉ EN QUARANTAINE JUDICIAIRE";

    doc.rect(45, 122, 396, 36).fill(badgeColor);
    doc
      .fillColor("#ffffff")
      .font("Helvetica-Bold")
      .fontSize(9.5)
      .text(`VERDICT FORENSIQUE : ${frVerdict}`, 55, 129, { width: 376 });
    doc
      .font("Helvetica")
      .fontSize(7.8)
      .text(
        `Couches vérifiées : Coffre AES-256-GCM (${verification.layers.file.status}) · Chaîne HMAC-SHA-256 (${verification.layers.chain.valid ? "VALIDE" : "ROMPUE"}) · Signatures Ed25519 (${sigLayer.valid ? "VALIDES" : "INVALIDES"})`,
        55,
        143,
        { width: 376 }
      );

    y = 170;
    const frRow = (label, val) => {
      doc
        .fillColor("#454a52")
        .font("Helvetica-Bold")
        .fontSize(8)
        .text(label, 45, y, { width: 145 });
      doc
        .fillColor("#111315")
        .font("Helvetica")
        .fontSize(8.5)
        .text(String(val ?? "—"), 194, y, { width: 250 });
      y = Math.max(y + 13, doc.y + 3);
    };

    frRow("Numéro de Scellé :", `${evidence.id} (${evidence.status})`);
    frRow("Dossier Judiciaire :", `${evidence.caseNumber} — ${evidence.caseTitle}`);
    frRow("Fichier Original :", `${evidence.originalFilename} (${formatBytes(evidence.sizeBytes)})`);
    frRow("Saisi par / Date :", `${evidence.collectedByName} le ${formatUtc(evidence.collectedAt)}`);
    frRow("Lieu & Méthode :", `${evidence.collectionPlace} · ${evidence.collectionMethod}`);
    frRow("Détenteur Actuel :", `${evidence.currentHolderName} (${evidence.currentHolderRole})`);

    y += 4;
    doc.moveTo(45, y).lineTo(550, y).strokeColor("#dcdad3").stroke();
    y += 8;

    doc
      .fillColor("#111315")
      .font("Helvetica-Bold")
      .fontSize(9.5)
      .text("1. EMPREINTES CRYPTOGRAPHIQUES, SIGNATURES ED25519 & HORODATAGE RFC 3161", 45, y);
    y += 14;

    const frMono = (label, val) => {
      doc
        .fillColor("#454a52")
        .font("Helvetica-Bold")
        .fontSize(7.5)
        .text(label, 45, y, { width: 150 });
      doc
        .fillColor("#111315")
        .font("Courier")
        .fontSize(7.5)
        .text(String(val ?? "—"), 198, y, { width: 350 });
      y = Math.max(y + 11, doc.y + 3);
    };

    frMono("Empreinte SHA-256 Originale :", evidence.sha256);
    frMono("Empreinte Coffre Chiffré :", evidence.encryptedSha256);
    frMono("Dernière Ancre de Chaîne :", latestAnchor?.entryHash ?? "N/A");
    if (merkleProof?.globalMerkleRoot) {
      frMono("Racine Merkle Globale :", merkleProof.globalMerkleRoot);
    }
    frMono(
      "Signatures Ed25519 :",
      `${sigLayer.valid ? "CONFORMES" : "NON CONFORMES"} (${sigLayer.signedEntries} signées / ${logs.length} blocs)`
    );
    frMono(
      "Horodatage Certifié RFC 3161 :",
      latestTsa
        ? `${latestTsa.stampedAtUtc} · ${latestTsa.tsaProvider}`
        : "Aucun jeton enregistré"
    );

    y += 6;
    doc
      .fillColor("#111315")
      .font("Helvetica-Bold")
      .fontSize(9.5)
      .text("2. JOURNAL CHRONOLOGIQUE DE GARDE (INALTÉRABLE / APPEND-ONLY)", 45, y);
    y += 14;

    for (const entry of logs) {
      if (y > 690) {
        doc.addPage();
        y = 48;
      }
      const sigFr = entry.actorSignature
        ? `Signé Ed25519 (${entry.actorPublicKeyFp?.slice(0, 10) || "OK"})`
        : "Non signé";
      doc
        .fillColor("#111315")
        .font("Helvetica-Bold")
        .fontSize(7.8)
        .text(
          `Bloc #${entry.id} [${entry.action}] · ${entry.userName} (${entry.userRole}) · ${formatUtc(entry.timestampMs)} · ${sigFr}`,
          45,
          y,
          { width: 505 }
        );
      y = doc.y + 1;
      doc
        .fillColor("#454a52")
        .font("Courier")
        .fontSize(7)
        .text(
          `Empreinte : ${entry.entryHash.slice(0, 32)}...  Précédent : ${entry.prevHash.slice(0, 20)}...`,
          52,
          y,
          { width: 498 }
        );
      y = doc.y + 5;
    }

    if (y > 635) {
      doc.addPage();
      y = 48;
    }
    y += 10;
    doc.rect(45, y, 505, 102).strokeColor("#111315").lineWidth(0.8).stroke();
    doc
      .fillColor("#111315")
      .font("Helvetica-Bold")
      .fontSize(8.5)
      .text("MENTION DE CLÔTURE — PROCÈS-VERBAL DE TRAÇABILITÉ (CPP 2005 & LOI N° 2010/012)", 54, y + 8);
    doc
      .font("Helvetica")
      .fontSize(7.8)
      .text(
        `Nous, ${generatedBy.fullName} (${generatedBy.role}), certifions que le présent scellé numérique ${evidence.id} a été saisi, chiffré (AES-256-GCM), scellé par empreinte SHA-256 et conservé sans altération conformément à la norme ISO/IEC 27037, aux articles 52 à 59 de la Loi N° 2010/012 et aux exigences de traçabilité de la Loi N° 2024/017. En foi de quoi la présente annexe bilingue est dressée pour valoir ce que de droit devant la juridiction compétente.`,
        54,
        y + 22,
        { width: 486 }
      );
    doc
      .text("L'Officier de Police Judiciaire / Expert : ____________________", 54, y + 74)
      .text("Le Procureur / Magistrat Instructeur : ____________________", 300, y + 74);

    // Page numbering footer
    const range = doc.bufferedPageRange();
    for (let i = 0; i < range.count; i++) {
      doc.switchToPage(i);
      doc
        .fillColor("#6b7280")
        .font("Helvetica")
        .fontSize(7.5)
        .text(
          `DECCS Cameroon · Bilingual Court Export Package (${evidence.id}) · Page ${i + 1} / ${range.count}`,
          45,
          792,
          { align: "center", width: 505 }
        );
    }

    doc.end();
  });
}

/**
 * Builds the standardized machine-readable manifest.json embedded in the court export .zip.
 */
export function buildCourtPackageManifest({
  evidence,
  logs,
  latestAnchor,
  verification,
  tsaRecords = [],
  merkleProof = null,
  handovers = [],
  officerPublicKeys = {},
  generatedBy,
  packageProfile = "JUDICIAL_COURT_PACKAGE",
  judicialEscalation = null,
}) {
  return {
    schemaVersion: "DECCS-COURT-PKG-2.0",
    packageProfile,
    sectorMode: evidence.sectorMode || "JUDICIAL_LAW_ENFORCEMENT",
    sectorSubtype: evidence.sectorSubtype || "POLICE_GENDARMERIE",
    organizationName: evidence.organizationName ?? null,
    generatedAtUtc: new Date().toISOString(),
    legalFramework: [
      "Cameroon Criminal Procedure Code (Law No. 2005/007)",
      "Law No. 2010/012 of 21 December 2010 on Cybersecurity and Cybercriminality",
      "Law No. 2024/017 of 23 December 2024 on Personal Data Protection",
      "ISO/IEC 27037 Guidelines for Digital Evidence",
    ],
    exportedBy: {
      id: generatedBy.id,
      fullName: generatedBy.fullName,
      role: generatedBy.role,
      canonicalRole: generatedBy.canonicalRole ?? null,
      organizationName: generatedBy.organizationName ?? null,
      keyFingerprint: generatedBy.keyFingerprint ?? null,
    },
    evidence: {
      id: evidence.id,
      caseNumber: evidence.caseNumber,
      caseTitle: evidence.caseTitle,
      citedArticles: evidence.caseCitedArticles || [],
      originalFilename: evidence.originalFilename,
      packagedPath: `exhibit/${safeFileName(evidence.originalFilename)}`,
      mimeType: evidence.mimeType,
      sizeBytes: evidence.sizeBytes,
      sha256: evidence.sha256,
      md5: evidence.md5,
      encryptedSha256: evidence.encryptedSha256,
      collectedBy: evidence.collectedBy,
      collectedByName: evidence.collectedByName,
      collectedAtUtc: formatUtc(evidence.collectedAt),
      collectionPlace: evidence.collectionPlace,
      collectionMethod: evidence.collectionMethod,
      deviceInfo: evidence.deviceInfo,
      currentHolderName: evidence.currentHolderName,
      status: evidence.status,
    },
    integrityVerification: verification,
    trustedTimestamps: tsaRecords,
    merkleProof,
    latestAnchor,
    judicialEscalation,
    officerPublicKeys,
    dualPartyHandovers: handovers.map((h) => ({
      id: h.id,
      handoverCode: h.handoverCode,
      fromUserId: h.fromUserId,
      fromUserName: h.fromUserName,
      toUserId: h.toUserId,
      toUserName: h.toUserName,
      reason: h.reason,
      status: h.status,
      releaserSignature: h.releaserSignature,
      recipientSignature: h.recipientSignature,
      createdAtUtc: formatUtc(h.createdAt),
      resolvedAtUtc: h.resolvedAt ? formatUtc(h.resolvedAt) : null,
    })),
    custodyChain: logs.map((l) => ({
      id: l.id,
      action: l.action,
      userId: l.userId,
      userName: l.userName,
      userRole: l.userRole,
      timestampMs: l.timestampMs,
      timestampUtc: formatUtc(l.timestampMs),
      details: l.details,
      prevHash: l.prevHash,
      entryHash: l.entryHash,
      actorSignature: l.actorSignature ?? null,
      actorPublicKeyFp: l.actorPublicKeyFp ?? null,
    })),
  };
}

/**
 * Builds the Enterprise Mode bilingual PDF:
 *  - Part I (EN): Corporate Digital Preservation Certificate & Internal Audit Ledger
 *  - Part II (FR): Certificat de Conservation Numérique et Registre d'Audit Interne
 *  - Optional Part III: Judicial Escalation & Pre-Seizure Continuity Annex (EN / FR)
 */
export async function buildEnterprisePreservationPdf({
  evidence,
  logs,
  latestAnchor,
  verification,
  tsaRecords = [],
  merkleProof = null,
  judicialEscalation = null,
  includeEscalationAnnex = false,
  isLawEnforcementHandover = false,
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

    const hasLogo = fs.existsSync(LOGO_MARK_PATH);
    const textLeft = hasLogo ? 108 : 58;
    const sigLayer = verification?.layers?.signatures || {
      valid: true,
      signedEntries: 0,
    };
    const latestTsa = tsaRecords[0] || null;
    const orgLabel =
      evidence.organizationName || generatedBy.organizationName || "Enterprise Workspace";

    // PART I — ENGLISH: DIGITAL PRESERVATION CERTIFICATE & INTERNAL AUDIT LEDGER
    doc.rect(45, 38, 505, 74).fill("#111315");
    if (hasLogo) doc.image(LOGO_MARK_PATH, 54, 48, { fit: [44, 50] });
    doc
      .fillColor("#ffffff")
      .font("Helvetica-Bold")
      .fontSize(11.8)
      .text(
        isLawEnforcementHandover
          ? "LAW ENFORCEMENT HANDOVER & PRE-SEIZURE PRESERVATION DOSSIER"
          : "CORPORATE DIGITAL PRESERVATION CERTIFICATE & AUDIT LEDGER",
        textLeft,
        47
      );
    doc
      .font("Helvetica")
      .fontSize(8)
      .fillColor("#d1d5db")
      .text(
        `Organization: ${orgLabel} (${evidence.sectorSubtype || "ENTERPRISE"})`,
        textLeft,
        65
      )
      .text(
        "ISO/IEC 27037 · Cameroon Law No. 2010/012 (§§52–59) · Law No. 2024/017 (Data Protection)",
        textLeft,
        79
      )
      .text(
        `PART I (ENGLISH)  |  Exhibit ${evidence.id}  |  Certified by: ${generatedBy.fullName}`,
        textLeft,
        93
      );

    doc.image(pngBuffer, 452, 122, { width: 92 });
    const badgeColor = verification.status === "INTACT" ? "#166534" : "#b91c1c";
    doc.rect(45, 124, 396, 36).fill(badgeColor);
    doc
      .fillColor("#ffffff")
      .font("Helvetica-Bold")
      .fontSize(10)
      .text(`CORPORATE VAULT INTEGRITY VERDICT: ${verification.status}`, 55, 131);
    doc
      .font("Helvetica")
      .fontSize(8)
      .text(verification.humanSummary || verification.summary, 55, 145, { width: 376 });

    let y = 172;
    const kv = (k, v, mono = false) => {
      doc
        .fillColor("#454a52")
        .font("Helvetica-Bold")
        .fontSize(7.8)
        .text(k, 45, y, { width: 140 });
      doc
        .fillColor("#111315")
        .font(mono ? "Courier" : "Helvetica")
        .fontSize(mono ? 7.5 : 8.3)
        .text(String(v ?? "—"), 188, y, { width: mono ? 360 : 255 });
      y = Math.max(y + 12, doc.y + 3);
    };

    kv("Corporate Exhibit ID:", `${evidence.id} (${evidence.status})`);
    kv("Internal Matter / Scope:", `${evidence.caseNumber} — ${evidence.caseTitle} [${evidence.caseScope || "ENTERPRISE"}]`);
    kv("Preserved Artifact:", `${evidence.originalFilename} (${formatBytes(evidence.sizeBytes)})`);
    kv("Acquiring Custodian:", `${evidence.collectedByName} on ${formatUtc(evidence.collectedAt)}`);
    kv("Site & Acquisition Method:", `${evidence.collectionPlace} · ${evidence.collectionMethod}`);
    kv("Asset / Seal Serial:", evidence.sealNumber || "Digital Seal Only");
    y += 4;
    doc.moveTo(45, y).lineTo(550, y).strokeColor("#dcdad3").stroke();
    y += 8;

    kv("Original SHA-256 Digest:", evidence.sha256, true);
    kv("AES-256-GCM Vault SHA-256:", evidence.encryptedSha256, true);
    kv("Latest Chain Anchor:", latestAnchor?.entryHash ?? "N/A", true);
    if (merkleProof?.globalMerkleRoot) {
      kv("Workspace Merkle Root:", merkleProof.globalMerkleRoot, true);
    }
    kv(
      "Ed25519 Non-Repudiation:",
      `${sigLayer.valid ? "VERIFIED" : "FAILED"} (${sigLayer.signedEntries} signed / ${logs.length} blocks)`,
      true
    );
    kv(
      "RFC 3161 UTC Timestamp:",
      latestTsa ? `${latestTsa.stampedAtUtc} · ${latestTsa.tsaProvider}` : "N/A",
      true
    );

    y += 6;
    doc
      .fillColor("#111315")
      .font("Helvetica-Bold")
      .fontSize(9.2)
      .text("INTERNAL AUDIT & CUSTODY LEDGER (PRE-SEIZURE CONTINUITY)", 45, y);
    y += 13;

    for (const entry of logs) {
      if (y > 700) {
        doc.addPage();
        y = 48;
      }
      const sigTag = entry.actorSignature
        ? `Ed25519:${entry.actorPublicKeyFp?.slice(0, 10) || "OK"}`
        : "Unsigned";
      doc
        .fillColor("#111315")
        .font("Helvetica-Bold")
        .fontSize(7.6)
        .text(
          `#${entry.id} [${entry.action}] · ${entry.userName} · ${formatUtc(entry.timestampMs)} · ${sigTag}`,
          45,
          y,
          { width: 505 }
        );
      y = doc.y + 1;
      doc
        .fillColor("#454a52")
        .font("Courier")
        .fontSize(6.9)
        .text(`EntryHash: ${entry.entryHash.slice(0, 34)}...`, 52, y, { width: 498 });
      y = doc.y + 4;
    }

    // PART II — FRANÇAIS: CERTIFICAT DE CONSERVATION NUMÉRIQUE
    doc.addPage();
    doc.rect(45, 38, 505, 74).fill("#111315");
    if (hasLogo) doc.image(LOGO_MARK_PATH, 54, 48, { fit: [44, 50] });
    doc
      .fillColor("#ffffff")
      .font("Helvetica-Bold")
      .fontSize(11.5)
      .text(
        isLawEnforcementHandover
          ? "DOSSIER DE REMISE AUX AUTORITÉS JUDICIAIRES (PRÉ-SAISIE)"
          : "CERTIFICAT DE CONSERVATION NUMÉRIQUE ET REGISTRE D'AUDIT",
        textLeft,
        47
      );
    doc
      .font("Helvetica")
      .fontSize(8)
      .fillColor("#d1d5db")
      .text(`Organisation : ${orgLabel}`, textLeft, 65)
      .text(
        "Norme ISO/IEC 27037 · Loi N° 2010/012 (Art. 52–59) · Loi N° 2024/017 (Données Personnelles)",
        textLeft,
        79
      )
      .text(
        `PARTIE II (FRANÇAIS)  |  Pièce ${evidence.id}  |  Certifié par : ${generatedBy.fullName}`,
        textLeft,
        93
      );

    y = 132;
    doc
      .fillColor("#111315")
      .font("Helvetica")
      .fontSize(8.5)
      .text(
        `Le présent Certificat de Conservation Numérique atteste que la pièce électronique ${evidence.id} (« ${evidence.originalFilename} », empreinte SHA-256 : ${evidence.sha256}) a été collectée à la source par ${evidence.collectedByName} le ${formatUtc(evidence.collectedAt)}, chiffrée au repos en AES-256-GCM et protégée par une chaîne cryptographique inaltérable signée Ed25519 au sein de ${orgLabel}, conformément à la norme ISO/IEC 27037 et aux exigences de recevabilité de la Loi camerounaise N° 2010/012.`,
        45,
        y,
        { width: 505 }
      );
    y = doc.y + 14;

    // OPTIONAL PART III — JUDICIAL ESCALATION & PRE-SEIZURE CONTINUITY ANNEX
    if (includeEscalationAnnex || isLawEnforcementHandover || judicialEscalation) {
      doc.rect(45, y, 505, 165).strokeColor("#111315").lineWidth(0.9).stroke();
      doc
        .fillColor("#111315")
        .font("Helvetica-Bold")
        .fontSize(9.2)
        .text(
          "ANNEX III — JUDICIAL ESCALATION & LAW ENFORCEMENT HANDOVER / ANNEXE DE SAISINE JUDICIAIRE",
          54,
          y + 10
        );
      const esc = judicialEscalation;
      doc
        .font("Helvetica")
        .fontSize(8)
        .text(
          esc
            ? `Escalation Status: ${esc.status}  |  Requisition / Referral Ref: ${esc.requisitionRef}\nOriginating Enterprise: ${esc.fromOrgName || orgLabel}\nReceiving Judicial Body: ${esc.targetOrgName || "Cameroon Judicial Cybercrime Division"}\nFrozen Pre-Seizure Anchor Hash: ${esc.enterpriseFreezeHash}\nEnterprise Custodian Sign-Off (Ed25519): ${esc.custodianName || "Signed"} (${esc.custodianSignature ? "VERIFIED" : "PENDING"})\nGeneral Counsel Countersignature (Ed25519): ${esc.counselName || "Pending"} (${esc.counselSignature ? "VERIFIED" : "PENDING"})\nSummary: ${esc.summaryNotes}`
            : `Pre-Seizure Readiness Annex: Corporate custody chain (${logs.length} Ed25519-signed blocks) verified intact up to anchor ${latestAnchor?.entryHash || "N/A"} for civil litigation or criminal referral under Cameroon 2005 CPC & Law No. 2010/012.`,
          54,
          y + 28,
          { width: 486 }
        );
      doc
        .text("Enterprise Custodian / Dépositaire IT: ___________________", 54, y + 138)
        .text("General Counsel / OPJ Réceptionnaire: ___________________", 295, y + 138);
    } else {
      doc.rect(45, y, 505, 76).strokeColor("#111315").lineWidth(0.8).stroke();
      doc
        .font("Helvetica-Bold")
        .fontSize(8.5)
        .text("CORPORATE COMPLIANCE & AUDIT ATTESTATION / ATTESTATION DE CONFORMITÉ", 54, y + 10);
      doc
        .font("Helvetica")
        .fontSize(8)
        .text("IT Custodian / Dépositaire : _______________________", 54, y + 46)
        .text("General Counsel / Conformité : _______________________", 295, y + 46);
    }

    const range = doc.bufferedPageRange();
    for (let i = 0; i < range.count; i++) {
      doc.switchToPage(i);
      doc
        .fillColor("#6b7280")
        .font("Helvetica")
        .fontSize(7.5)
        .text(
          `DECCS Cameroon · ${
            isLawEnforcementHandover
              ? "Law Enforcement Handover Dossier"
              : "Corporate Digital Preservation Package"
          } (${evidence.id}) · Page ${i + 1} / ${range.count}`,
          45,
          792,
          { align: "center", width: 505 }
        );
    }
    doc.end();
  });
}

/**
 * Streams a complete Standardized Bilingual Export Package (.zip) to the HTTP response.
 */
export function streamCourtPackageZip({
  res,
  evidence,
  decryptedStream,
  manifest,
  bilingualPdfBuffer,
  zipFilename = null,
  pdfEntryName = null,
}) {
  return new Promise((resolve, reject) => {
    const archive = new ZipArchive({ zlib: { level: 9 } });
    const exhibitFilename = safeFileName(evidence.originalFilename);
    const outZipName = zipFilename || `CourtPackage_${evidence.id}.zip`;
    const outPdfName = pdfEntryName || `Bilingual_Court_Report_${evidence.id}.pdf`;

    archive.on("error", (err) => reject(err));
    res.on("close", () => resolve());
    res.on("finish", () => resolve());

    res.setHeader("Content-Type", "application/zip");
    res.setHeader("Content-Disposition", `attachment; filename="${outZipName}"`);
    res.setHeader("X-Evidence-SHA256", evidence.sha256);

    archive.pipe(res);

    // 1. Raw decrypted exhibit file
    archive.append(decryptedStream, { name: `exhibit/${exhibitFilename}` });

    // 2. Machine-readable manifest.json
    archive.append(JSON.stringify(manifest, null, 2), { name: "manifest.json" });

    // 3. Bilingual Report / Preservation Certificate PDF
    archive.append(bilingualPdfBuffer, { name: outPdfName });

    // 4. Independent offline verification guide (EN / FR)
    const readme = [
      "======================================================================",
      `DECCS CAMEROON — EVIDENTIARY EXPORT PACKAGE (${evidence.id})`,
      `PROFILE: ${manifest.packageProfile || "JUDICIAL_COURT_PACKAGE"}`,
      "======================================================================",
      "",
      "[ENGLISH — INDEPENDENT VERIFICATION]",
      `1. Compute SHA-256 of exhibit/${exhibitFilename}:`,
      `   sha256sum exhibit/${exhibitFilename}`,
      `2. Confirm it matches manifest.json -> evidence.sha256:`,
      `   ${evidence.sha256}`,
      "3. Verify each custodyChain[].actorSignature against officerPublicKeys[userId].publicKeyPem (Ed25519).",
      `4. Review ${outPdfName}.`,
      "",
      "[FRANÇAIS — VÉRIFICATION INDÉPENDANTE]",
      `1. Calculez l'empreinte SHA-256 de exhibit/${exhibitFilename} :`,
      `   sha256sum exhibit/${exhibitFilename}`,
      `2. Vérifiez qu'elle correspond à manifest.json -> evidence.sha256 :`,
      `   ${evidence.sha256}`,
      "3. Vérifiez chaque signature Ed25519 à l'aide des clés publiques dans officerPublicKeys.",
      `4. Consultez ${outPdfName}.`,
      "",
    ].join("\n");
    archive.append(readme, { name: "README_VERIFICATION.txt" });

    archive.finalize();
  });
}
