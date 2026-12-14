import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const KB_PATH = path.resolve(__dirname, "../data/cameroon_law_kb.json");
const LAW_KB = JSON.parse(fs.readFileSync(KB_PATH, "utf8"));

function normalizeText(str) {
  return String(str || "")
    .toLowerCase()
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/[^a-z0-9\s-]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

/**
 * Scores every statute in cameroon_law_kb.json against the investigator's
 * case title and optional context using weighted phrase + token matching.
 */
export function retrieveMatchingStatutes(caseTitle, optionalContext = "") {
  const combined = normalizeText(`${caseTitle} ${optionalContext}`);
  const titleNorm = normalizeText(caseTitle);
  const tokens = new Set(combined.split(" ").filter((t) => t.length >= 3));

  const scored = LAW_KB.map((entry) => {
    let score = 0;
    const matchedKeywords = [];

    for (const rawKw of entry.keywords) {
      const kw = normalizeText(rawKw);
      if (!kw) continue;

      if (titleNorm.includes(kw)) {
        // Multi-word exact phrase in Case Title receives highest weight
        const weight = kw.includes(" ") ? 5.5 : 3.2;
        score += weight;
        matchedKeywords.push(rawKw);
      } else if (combined.includes(kw)) {
        const weight = kw.includes(" ") ? 3.5 : 2.0;
        score += weight;
        matchedKeywords.push(rawKw);
      } else {
        // Partial root match (e.g. "phish" <-> "phishing", "blackmail" <-> "blackmailing")
        const kwParts = kw.split(" ").filter((p) => p.length >= 4);
        for (const part of kwParts) {
          for (const tok of tokens) {
            if (tok.startsWith(part.slice(0, 5)) || part.startsWith(tok.slice(0, 5))) {
              score += 0.9;
              if (!matchedKeywords.includes(rawKw)) matchedKeywords.push(rawKw);
              break;
            }
          }
        }
      }
    }

    // Procedural admissibility entry (S52) acts as fallback only unless nothing stronger hits
    if (entry.id === "L2010_012_S52") {
      score *= 0.35;
    }

    return { entry, score, matchedKeywords };
  }).sort((a, b) => b.score - a.score);

  const positive = scored.filter((s) => s.score >= 1.5);
  let selected;
  let confidence;

  if (positive.length === 0) {
    // Generic cybercrime fallback: Digital Evidence Admissibility + Unauthorized Access
    const fallbackIds = ["L2010_012_S52", "L2010_012_S65"];
    selected = fallbackIds
      .map((id) => scored.find((s) => s.entry.id === id))
      .filter(Boolean);
    confidence = 0.42;
  } else {
    const topScore = positive[0].score;
    selected = positive
      .filter((s, idx) => idx === 0 || (idx < 3 && s.score >= topScore * 0.38))
      .slice(0, 3);
    confidence = Math.min(0.97, Number((0.56 + Math.min(topScore, 14) * 0.03).toFixed(2)));
  }

  return { selected, confidence };
}

function formatLawForClient(entry, lang) {
  const l = lang === "fr" ? "fr" : "en";
  return {
    id: entry.id,
    law_name: entry.law_name,
    short_citation: entry.short_citation,
    article_number: entry.article_number,
    offense_title: entry.offense_title[l],
    legal_definition: entry.legal_definition[l],
    constitutive_elements: entry.constitutive_elements[l],
    statutory_penalties: {
      imprisonment: l === "fr" ? entry.statutory_penalties.imprisonment_fr : entry.statutory_penalties.imprisonment_en,
      fine_fcfa: entry.statutory_penalties.fine_fcfa,
    },
    forensic_requirements: entry.forensic_requirements[l],
  };
}

/**
 * Deterministic court-ready description builder (100% offline fallback).
 * Supports phrasing variations when the investigator clicks "Regenerate".
 */
function buildDeterministicDescription({
  caseTitle,
  optionalContext,
  matchedLaws,
  lang,
  variation = 0,
}) {
  const primary = matchedLaws[0];
  const secondary = matchedLaws.slice(1);
  const citationList = matchedLaws
    .map((m) => `${m.law_name} (${m.article_number})`)
    .join("; ");
  const extraCtx = optionalContext?.trim() ? ` ${optionalContext.trim()}` : "";
  const v = Number(variation || 0) % 3;

  if (lang === "fr") {
    const secondaryClause =
      secondary.length > 0
        ? ` ainsi que les dispositions complémentaires de ${secondary
            .map((s) => `${s.law_name}, ${s.article_number} (${s.offense_title})`)
            .join(" et ")}`
        : "";
    const firstForensic = primary.forensic_requirements[0] || "";

    if (v === 1) {
      return (
        `Dossier d'enquête judiciaire ouvert pour « ${caseTitle} », provisoirement qualifié au titre de ` +
        `${citationList}.${extraCtx} Les faits portent sur : ${primary.legal_definition} ` +
        `Peines encourues : ${primary.statutory_penalties.imprisonment} et/ou amende de ${primary.statutory_penalties.fine_fcfa}. ` +
        `Mesures forensiques prioritaires (ISO/IEC 27037) : ${firstForensic}.`
      );
    }
    if (v === 2) {
      return (
        `Procédure cybercriminelle relative à « ${caseTitle} ». Qualification légale présumée : ` +
        `${primary.offense_title} (${primary.law_name}, ${primary.article_number})${secondaryClause}.${extraCtx} ` +
        `L'enquête vise à établir les éléments constitutifs requis, préserver l'intégrité cryptographique SHA-256 des scellés numériques conformément aux articles 52 à 59 de la Loi n° 2010/012, et exécuter les réquisitions judiciaires utiles (opérateurs télécoms / ANTIC).`
      );
    }
    return (
      `Enquête numérique ouverte concernant « ${caseTitle} » sur le fondement de ${primary.law_name}, ` +
      `${primary.article_number} (${primary.offense_title})${secondaryClause}.${extraCtx} ` +
      `Conformément à la norme ISO/IEC 27037 et aux articles 52 à 59 de la Loi n° 2010/012, tous les éléments numériques saisis doivent être scellés par empreinte SHA-256, conservés sous chiffrement AES-256-GCM avec chaîne de traçabilité ininterrompue, et complétés par les réquisitions judiciaires nécessaires. ` +
      `Sanctions légales applicables : ${primary.statutory_penalties.imprisonment} et/ou ${primary.statutory_penalties.fine_fcfa}.`
    );
  }

  // English formal judicial descriptions
  const secondaryClause =
    secondary.length > 0
      ? `, read together with ${secondary
          .map((s) => `${s.law_name} (${s.article_number} — ${s.offense_title})`)
          .join(" and ")}`
      : "";
  const firstForensic = primary.forensic_requirements[0] || "";

  if (v === 1) {
    return (
      `Formal cybercrime investigation opened regarding "${caseTitle}", preliminarily qualified under ` +
      `${citationList}.${extraCtx} Core statutory scope: ${primary.legal_definition} ` +
      `Applicable penalties: ${primary.statutory_penalties.imprisonment} and/or a fine of ${primary.statutory_penalties.fine_fcfa}. ` +
      `Immediate ISO/IEC 27037 forensic action: ${firstForensic}.`
    );
  }
  if (v === 2) {
    return (
      `Digital forensic docket initiated for "${caseTitle}" under ${primary.law_name} (${primary.article_number} — ${primary.offense_title})${secondaryClause}.${extraCtx} ` +
      `Investigative objective is to substantiate the statutory elements of proof, preserve all seized artifacts with unbroken SHA-256 and HMAC-SHA-256 chain-of-custody records (Law No. 2010/012 Sections 52–59), and coordinate required judicial requisitions and ANTIC technical attribution.`
    );
  }
  return (
    `Investigation opened concerning "${caseTitle}" pursuant to ${primary.law_name}, ${primary.article_number} (${primary.offense_title})${secondaryClause}.${extraCtx} ` +
    `In accordance with ISO/IEC 27037 and Sections 52–59 of Law No. 2010/012 on digital evidence admissibility, all seized electronic artifacts must be hash-verified (SHA-256), sealed in encrypted custody with an unbroken transfer ledger, and supported by judicial requisitions to relevant operators or ANTIC. ` +
    `Statutory penalty range: ${primary.statutory_penalties.imprisonment} and/or ${primary.statutory_penalties.fine_fcfa}.`
  );
}

/**
 * Optional grounded LLM synthesis using any standard chat-completions endpoint
 * (e.g. local Ollama or hosted API) configured via LLM_API_URL + LLM_API_KEY.
 * Strictly constrained to cite ONLY retrieved KB articles (never invents laws).
 */
async function tryGroundedLlmSynthesis({
  caseTitle,
  optionalContext,
  matchedLaws,
  lang,
}) {
  const apiUrl = process.env.LLM_API_URL;
  const apiKey = process.env.LLM_API_KEY;
  if (!apiUrl || !apiKey) return null;

  const model = process.env.LLM_MODEL || "llama-3.1-8b-instant";
  const langLabel = lang === "fr" ? "French" : "English";
  const systemInstruction =
    "You are a Cameroonian digital forensics legal drafting assistant. " +
    "Write ONE formal, concise, court-ready Case Description paragraph (70–110 words) " +
    `in ${langLabel} for an investigator. ` +
    "STRICT RULE: ONLY cite the exact laws and article numbers provided in RETRIEVED_STATUTES. " +
    "NEVER invent, modify, or guess any article number or penalty. Mention ISO/IEC 27037 evidence preservation.";

  const userPrompt = JSON.stringify({
    caseTitle,
    optionalContext,
    RETRIEVED_STATUTES: matchedLaws.map((m) => ({
      law: m.law_name,
      article: m.article_number,
      offense: m.offense_title,
      penalties: m.statutory_penalties,
      key_forensic_step: m.forensic_requirements[0],
    })),
  });

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    const res = await fetch(apiUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${apiKey}`,
      },
      signal: controller.signal,
      body: JSON.stringify({
        model,
        temperature: 0.2,
        max_tokens: 260,
        messages: [
          { role: "system", content: systemInstruction },
          { role: "user", content: userPrompt },
        ],
      }),
    });
    clearTimeout(timer);
    if (!res.ok) return null;
    const data = await res.json();
    const text = data?.choices?.[0]?.message?.content?.trim();
    return text && text.length >= 40 ? text : null;
  } catch {
    return null;
  }
}

export async function suggestLegalDescription({
  caseTitle,
  language = "en",
  optionalContext = "",
  variation = 0,
}) {
  const lang = language === "fr" ? "fr" : "en";
  const { selected, confidence } = retrieveMatchingStatutes(caseTitle, optionalContext);
  const matchedLaws = selected.map((s) => formatLawForClient(s.entry, lang));
  const topEntry = selected[0].entry;
  const detectedCategory =
    lang === "fr" ? topEntry.category_fr : topEntry.category_en;

  let synthesisMode = "local-grounded";
  let suggested = null;

  if (variation === 0 && process.env.LLM_API_URL && process.env.LLM_API_KEY) {
    suggested = await tryGroundedLlmSynthesis({
      caseTitle,
      optionalContext,
      matchedLaws,
      lang,
    });
    if (suggested) synthesisMode = "llm-grounded";
  }

  if (!suggested) {
    suggested = buildDeterministicDescription({
      caseTitle,
      optionalContext,
      matchedLaws,
      lang,
      variation,
    });
  }

  return {
    suggested_description: suggested,
    matched_laws: matchedLaws,
    confidence_score: confidence,
    detected_category: detectedCategory,
    language: lang,
    synthesis_mode: synthesisMode,
  };
}
