import { DEFAULT_JUDICIAL_ORG_ID } from "../services/sectorRoleService.js";

function toAlert(row) {
  if (!row) return null;
  return {
    id: Number(row.id),
    organizationId: row.organization_id || DEFAULT_JUDICIAL_ORG_ID,
    fingerprint: row.fingerprint,
    category: row.category,
    severity: row.severity,
    evidenceId: row.evidence_id ?? null,
    userId: row.user_id ?? null,
    title: row.title,
    details: row.details,
    legalBasis: row.legal_basis ?? null,
    status: row.status,
    occurrences: Number(row.occurrences),
    incidentId: row.incident_id ?? null,
    createdAt: Number(row.created_at),
    updatedAt: Number(row.updated_at),
  };
}

function toIncident(row, events = undefined) {
  if (!row) return null;
  let reportingBodies = [];
  try {
    reportingBodies = Array.isArray(row.reporting_bodies)
      ? row.reporting_bodies
      : JSON.parse(row.reporting_bodies || "[]");
  } catch {
    reportingBodies = [];
  }
  return {
    id: row.id,
    organizationId: row.organization_id || DEFAULT_JUDICIAL_ORG_ID,
    incidentCode: row.incident_code,
    evidenceId: row.evidence_id ?? null,
    category: row.category,
    severity: row.severity,
    title: row.title,
    description: row.description,
    status: row.status,
    reportable: Boolean(row.reportable),
    reportingBodies,
    assignedTo: row.assigned_to ?? null,
    assignedToName: row.assigned_to_name ?? null,
    openedBy: row.opened_by ?? null,
    openedByName: row.opened_by_name ?? null,
    sourceAlertId: row.source_alert_id ? Number(row.source_alert_id) : null,
    resolutionType: row.resolution_type ?? null,
    resolutionNotes: row.resolution_notes ?? null,
    resolvedBy: row.resolved_by ?? null,
    resolvedByName: row.resolved_by_name ?? null,
    openedAt: Number(row.opened_at),
    resolvedAt: row.resolved_at ? Number(row.resolved_at) : null,
    ...(events !== undefined ? { events } : {}),
  };
}

function toIncidentEvent(row) {
  return {
    id: Number(row.id),
    incidentId: row.incident_id,
    userId: row.user_id ?? null,
    userName: row.user_name ?? null,
    eventType: row.event_type,
    notes: row.notes ?? null,
    timestampMs: Number(row.timestamp_ms),
  };
}

export function createSecurityOpsRepo(pool) {
  return {
    async upsertAlert({
      organizationId = DEFAULT_JUDICIAL_ORG_ID,
      fingerprint,
      category,
      severity,
      evidenceId = null,
      userId = null,
      title,
      details,
      legalBasis = null,
    }) {
      const orgId = organizationId || DEFAULT_JUDICIAL_ORG_ID;
      const now = Date.now();
      const existing = await pool.query(
        `SELECT * FROM security_alerts
          WHERE organization_id = $1 AND fingerprint = $2 AND status IN ('OPEN', 'ACKNOWLEDGED')
          ORDER BY id DESC LIMIT 1`,
        [orgId, fingerprint]
      );
      if (existing.rows[0]) {
        const { rows } = await pool.query(
          `UPDATE security_alerts
              SET occurrences = occurrences + 1,
                  details = $2,
                  severity = $3,
                  updated_at = $4
            WHERE id = $1
            RETURNING *`,
          [existing.rows[0].id, details, severity, now]
        );
        return { alert: toAlert(rows[0]), created: false };
      }

      const { rows } = await pool.query(
        `INSERT INTO security_alerts (
           organization_id, fingerprint, category, severity, evidence_id, user_id,
           title, details, legal_basis, status, occurrences, created_at, updated_at
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'OPEN',1,$10,$10)
         RETURNING *`,
        [
          orgId,
          fingerprint,
          category,
          severity,
          evidenceId,
          userId,
          title,
          details,
          legalBasis,
          now,
        ]
      );
      return { alert: toAlert(rows[0]), created: true };
    },

    async findAlertById(id, { organizationId = null } = {}) {
      const { rows } = await pool.query(
        `SELECT * FROM security_alerts
          WHERE id = $1
            AND ($2::uuid IS NULL OR organization_id = $2)`,
        [id, organizationId]
      );
      return toAlert(rows[0]);
    },

    async listAlerts({ status = null, organizationId = null } = {}) {
      const { rows } = await pool.query(
        `SELECT * FROM security_alerts
          WHERE ($1::text IS NULL OR status = $1)
            AND ($2::uuid IS NULL OR organization_id = $2)
          ORDER BY
            CASE severity
              WHEN 'CRITICAL' THEN 1
              WHEN 'HIGH' THEN 2
              WHEN 'MEDIUM' THEN 3
              ELSE 4
            END,
            updated_at DESC, id DESC`,
        [status, organizationId]
      );
      return rows.map(toAlert);
    },

    async updateAlertStatus(id, { status, incidentId = null }) {
      const { rows } = await pool.query(
        `UPDATE security_alerts
            SET status = $2,
                incident_id = COALESCE($3, incident_id),
                updated_at = $4
          WHERE id = $1
          RETURNING *`,
        [id, status, incidentId, Date.now()]
      );
      return toAlert(rows[0]);
    },

    async createIncident({
      organizationId = DEFAULT_JUDICIAL_ORG_ID,
      evidenceId = null,
      category,
      severity,
      title,
      description,
      reportable = false,
      reportingBodies = [],
      assignedTo = null,
      openedBy = null,
      sourceAlertId = null,
    }) {
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const codeRes = await client.query(
          `SELECT 'INC-' || EXTRACT(YEAR FROM now())::int || '-' ||
                  LPAD(nextval('incident_number_seq')::text, 4, '0') AS code`
        );
        const incidentCode = codeRes.rows[0].code;
        const now = Date.now();

        const { rows } = await client.query(
          `INSERT INTO security_incidents (
             organization_id, incident_code, evidence_id, category, severity, title, description,
             status, reportable, reporting_bodies, assigned_to, opened_by,
             source_alert_id, opened_at
           ) VALUES ($1,$2,$3,$4,$5,$6,$7,'OPEN',$8,$9,$10,$11,$12,$13)
           RETURNING *`,
          [
            organizationId || DEFAULT_JUDICIAL_ORG_ID,
            incidentCode,
            evidenceId,
            category,
            severity,
            title,
            description,
            Boolean(reportable),
            JSON.stringify(reportingBodies || []),
            assignedTo,
            openedBy,
            sourceAlertId,
            now,
          ]
        );
        const inc = rows[0];

        await client.query(
          `INSERT INTO incident_events (incident_id, user_id, event_type, notes, timestamp_ms)
           VALUES ($1, $2, 'INCIDENT_OPENED', $3, $4)`,
          [
            inc.id,
            openedBy,
            `Opened ${incidentCode} (${severity}) — ${title}`,
            now,
          ]
        );

        if (sourceAlertId) {
          await client.query(
            `UPDATE security_alerts
                SET status = 'ESCALATED', incident_id = $2, updated_at = $3
              WHERE id = $1`,
            [sourceAlertId, inc.id, now]
          );
        }

        await client.query("COMMIT");
        return this.findIncidentById(inc.id);
      } catch (err) {
        await client.query("ROLLBACK");
        throw err;
      } finally {
        client.release();
      }
    },

    async findIncidentById(id, { organizationId = null } = {}) {
      const { rows } = await pool.query(
        `SELECT i.*,
                au.full_name AS assigned_to_name,
                ou.full_name AS opened_by_name,
                ru.full_name AS resolved_by_name
           FROM security_incidents i
           LEFT JOIN users au ON au.id = i.assigned_to
           LEFT JOIN users ou ON ou.id = i.opened_by
           LEFT JOIN users ru ON ru.id = i.resolved_by
          WHERE i.id = $1
            AND ($2::uuid IS NULL OR i.organization_id = $2)`,
        [id, organizationId]
      );
      if (!rows[0]) return null;
      const evRes = await pool.query(
        `SELECT e.*, u.full_name AS user_name
           FROM incident_events e
           LEFT JOIN users u ON u.id = e.user_id
          WHERE e.incident_id = $1
          ORDER BY e.id ASC`,
        [id]
      );
      return toIncident(rows[0], evRes.rows.map(toIncidentEvent));
    },

    async listIncidents({ status = null, organizationId = null } = {}) {
      const { rows } = await pool.query(
        `SELECT i.*,
                au.full_name AS assigned_to_name,
                ou.full_name AS opened_by_name,
                ru.full_name AS resolved_by_name
           FROM security_incidents i
           LEFT JOIN users au ON au.id = i.assigned_to
           LEFT JOIN users ou ON ou.id = i.opened_by
           LEFT JOIN users ru ON ru.id = i.resolved_by
          WHERE ($1::text IS NULL OR i.status = $1)
            AND ($2::uuid IS NULL OR i.organization_id = $2)
          ORDER BY i.opened_at DESC`,
        [status, organizationId]
      );
      return rows.map((r) => toIncident(r));
    },

    async updateIncident(
      id,
      {
        status = null,
        assignedTo = undefined,
        resolutionType = null,
        resolutionNotes = null,
        resolvedBy = null,
        actorId = null,
        eventType = "STATUS_UPDATED",
        eventNotes = null,
      }
    ) {
      const now = Date.now();
      const setAssigned = assignedTo !== undefined;
      const isResolved = status === "RESOLVED";
      const { rows } = await pool.query(
        `UPDATE security_incidents
            SET status = COALESCE($2, status),
                assigned_to = CASE WHEN $3::boolean THEN $4 ELSE assigned_to END,
                resolution_type = COALESCE($5, resolution_type),
                resolution_notes = COALESCE($6, resolution_notes),
                resolved_by = CASE WHEN $7::boolean THEN $8 ELSE resolved_by END,
                resolved_at = CASE WHEN $7::boolean THEN $9 ELSE resolved_at END
          WHERE id = $1
          RETURNING id`,
        [
          id,
          status,
          setAssigned,
          setAssigned ? assignedTo : null,
          resolutionType,
          resolutionNotes,
          isResolved,
          resolvedBy || actorId,
          now,
        ]
      );
      if (!rows[0]) return null;

      await pool.query(
        `INSERT INTO incident_events (incident_id, user_id, event_type, notes, timestamp_ms)
         VALUES ($1, $2, $3, $4, $5)`,
        [
          id,
          actorId,
          eventType,
          eventNotes ||
            (isResolved
              ? `Resolved (${resolutionType || "CONTAINED"}): ${resolutionNotes || ""}`
              : `Incident updated to ${status || "current state"}`),
          now,
        ]
      );
      return this.findIncidentById(id);
    },
  };
}
