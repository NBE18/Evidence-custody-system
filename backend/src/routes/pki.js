import { Router } from "express";
import { HttpError, requireRole } from "../middleware/auth.js";
import { isUuid, requireOneOf, requireString } from "../validation.js";

export const REVOCATION_REASONS = [
  "KEY_COMPROMISE",
  "SUSPENDED_OPJ",
  "AFFILIATION_CHANGED",
  "CESSATION_OF_OPERATION",
  "SUPERSEDED",
];

export function pkiRoutes({
  pkiService,
  pkiRepo = null,
  userRepo,
  fileEncryptionKey = null,
  authenticate,
}) {
  const router = Router();

  // GET /api/pki/status — CA Trust Anchor & CRL summary
  router.get("/status", authenticate, async (req, res) => {
    const ca = pkiService.getCaInfo();
    const [orgUsers, revocations] = await Promise.all([
      userRepo.list({ organizationId: req.user.organizationId }),
      pkiRepo
        ? pkiRepo.listRevocations({ organizationId: req.user.organizationId })
        : Promise.resolve([]),
    ]);
    const issuedCount = orgUsers.filter((u) => Boolean(u.x509CertPem)).length;
    const activeCount = orgUsers.filter(
      (u) =>
        Boolean(u.x509CertPem) &&
        !u.x509RevokedAt &&
        (!u.x509ExpiresAt || Number(u.x509ExpiresAt) > Date.now())
    ).length;

    res.json({
      ...ca,
      organizationId: req.user.organizationId,
      issuedCount,
      activeCount,
      revokedCount: revocations.length,
    });
  });

  // GET /api/pki/ca-bundle.pem — public Root + Issuing CA chain for offline verification
  router.get("/ca-bundle.pem", (req, res) => {
    const pem = pkiService.getCaBundlePem();
    res.setHeader("Content-Type", "application/x-pem-file");
    res.setHeader("Content-Disposition", 'attachment; filename="ANTIC_DECCS_CA_Bundle.pem"');
    res.send(pem);
  });

  // GET /api/pki/crl — Issuing-CA-signed Certificate Revocation List (CRL)
  router.get("/crl", authenticate, async (req, res) => {
    const revocations = pkiRepo
      ? await pkiRepo.listRevocations({ organizationId: req.user.organizationId })
      : [];
    const crl = pkiService.buildSignedCrl(revocations);
    res.json({ crl });
  });

  // POST /api/pki/issue/:userId — Admin issues or renews an ANTIC-compatible X.509 v3 certificate
  router.post(
    "/issue/:userId",
    authenticate,
    requireRole("ADMIN"),
    async (req, res) => {
      if (!isUuid(req.params.userId)) throw new HttpError(404, "User not found");
      const target = await userRepo.findById(req.params.userId);
      if (!target || target.organizationId !== req.user.organizationId) {
        throw new HttpError(404, "User not found");
      }
      const keyPair = await userRepo.ensureOfficerKeyPair(target.id, fileEncryptionKey);
      if (!keyPair?.publicKeyPem) {
        throw new HttpError(500, "Could not provision Ed25519 key pair for X.509 certificate");
      }
      const validityDays = Math.min(
        Math.max(Number(req.body?.validityDays) || 365, 30),
        1095
      );
      const issued = pkiService.issueOfficerCertificate({
        fullName: target.fullName,
        email: target.email,
        role: target.roleLabels?.en || target.role,
        organizationName:
          target.organizationName || "Cameroon Judicial Cybercrime Division",
        publicKeyPem: keyPair.publicKeyPem,
        validityDays,
      });

      const updatedUser = await userRepo.setCertificate(target.id, {
        certPem: issued.certPem,
        serialNumber: issued.serialNumber,
        issuedAt: issued.issuedAt,
        expiresAt: issued.expiresAt,
      });

      res.status(201).json({
        user: updatedUser,
        certificate: {
          serialNumber: issued.serialNumber,
          issuedAt: issued.issuedAt,
          expiresAt: issued.expiresAt,
          ...issued.meta,
          certPem: issued.certPem,
        },
      });
    }
  );

  // POST /api/pki/revoke/:userId — Admin revokes an officer's X.509 cert & publishes to append-only CRL
  router.post(
    "/revoke/:userId",
    authenticate,
    requireRole("ADMIN"),
    async (req, res) => {
      if (!isUuid(req.params.userId)) throw new HttpError(404, "User not found");
      const target = await userRepo.findById(req.params.userId);
      if (!target || target.organizationId !== req.user.organizationId) {
        throw new HttpError(404, "User not found");
      }
      if (!target.x509Serial || !target.x509CertPem) {
        throw new HttpError(400, "User does not have an active X.509 certificate to revoke");
      }
      if (target.x509RevokedAt) {
        throw new HttpError(409, "Officer X.509 certificate is already revoked");
      }

      const reason =
        req.body?.reason !== undefined
          ? requireOneOf(req.body, "reason", REVOCATION_REASONS)
          : "KEY_COMPROMISE";
      const revokedAt = Date.now();

      const revocation = pkiRepo
        ? await pkiRepo.recordRevocation({
            organizationId: target.organizationId,
            serialNumber: target.x509Serial,
            userId: target.id,
            revokedBy: req.user.id,
            reason,
            revokedAt,
          })
        : { serialNumber: target.x509Serial, reason, revokedAt };

      const updatedUser = await userRepo.markCertificateRevoked(target.id, {
        revokedAt,
        reason,
      });

      res.json({ user: updatedUser, revocation });
    }
  );

  // POST /api/pki/verify-cert — Verifies any X.509 PEM certificate against ANTIC CA chain & live CRL
  router.post("/verify-cert", authenticate, async (req, res) => {
    const certPem = requireString(req.body, "certPem", { min: 64, max: 16384 });
    const revokedSerials = pkiRepo
      ? await pkiRepo.listAllRevokedSerials()
      : new Set();
    const verification = pkiService.verifyCertificate({
      certPem,
      revokedSerials,
    });
    res.json({ verification });
  });

  return router;
}
