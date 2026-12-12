import { Router } from 'express';
import type { Db } from '../db/types';
import type { Config } from '../config';
import { asyncHandler } from '../lib/http';
import { listAuditEvents } from '../lib/audit';
import { countUsers } from '../modules/auth/service';
import { requireAuth } from '../middleware/auth';

interface ConnectionRow {
  status: string;
  display_phone: string | null;
  phone_number_id: string | null;
  last_error: string | null;
  last_connected_at: string | null;
}

interface ProviderRow {
  provider: string;
  model: string;
  is_enabled: boolean;
  api_key_cipher: string | null;
  last_health_status: string | null;
  last_health_check_at: string | null;
}

const startedAt = Date.now();

/**
 * Overview payload. Every number here is read from the database or the process;
 * nothing is estimated or invented. Unconfigured integrations report themselves
 * as unconfigured rather than showing placeholder activity.
 */
export function createOverviewRouter(db: Db, config: Config): Router {
  const router = Router();

  router.get(
    '/',
    requireAuth,
    asyncHandler(async (_req, res) => {
      const dbStarted = Date.now();
      let databaseOk = true;
      let databaseError: string | null = null;
      try {
        await db.query('SELECT 1');
      } catch (error) {
        databaseOk = false;
        // Never surface the driver message: it can embed the connection string.
        databaseError = 'database_unreachable';
      }
      const databaseLatencyMs = Date.now() - dbStarted;

      const migrations = await db
        .query<{ version: string; name: string; applied_at: string }>(
          'SELECT version, name, applied_at FROM schema_migrations ORDER BY version',
        )
        .catch(() => []);

      const connections = await db
        .query<ConnectionRow>(
          `SELECT status, display_phone, phone_number_id, last_error, last_connected_at
             FROM whatsapp_connections ORDER BY created_at ASC`,
        )
        .catch(() => []);

      const providers = await db
        .query<ProviderRow>(
          `SELECT provider, model, is_enabled, api_key_cipher, last_health_status, last_health_check_at
             FROM ai_providers ORDER BY priority ASC`,
        )
        .catch(() => []);

      const activeSessions = await db
        .query<{ count: number }>(
          `SELECT count(*)::int AS count FROM sessions WHERE revoked_at IS NULL AND expires_at > now()`,
        )
        .catch(() => [{ count: 0 }]);

      const totals = {
        users: await countUsers(db).catch(() => 0),
      };

      const recentActivity = await listAuditEvents(db, 8).catch(() => []);

      const whatsappConfigured = Boolean(
        process.env.WHATSAPP_ACCESS_TOKEN && process.env.WHATSAPP_PHONE_NUMBER_ID,
      );

      const aiProviderStatus = providers.map((row) => ({
        provider: row.provider,
        model: row.model,
        enabled: row.is_enabled,
        keyConfigured: Boolean(row.api_key_cipher),
        lastHealthStatus: row.last_health_status,
        lastHealthCheckAt: row.last_health_check_at,
      }));

      res.json({
        system: {
          status: databaseOk ? 'operational' : 'degraded',
          version: config.appVersion,
          environment: config.env,
          uptimeSeconds: Math.floor((Date.now() - startedAt) / 1000),
        },
        database: {
          ok: databaseOk,
          engine: db.kind,
          durable: db.durable,
          latencyMs: databaseLatencyMs,
          error: databaseError,
          migrations,
        },
        whatsapp: {
          credentialsPresent: whatsappConfigured,
          connections: connections.map((row) => ({
            status: row.status,
            displayPhone: row.display_phone,
            phoneNumberId: row.phone_number_id,
            lastError: row.last_error,
            lastConnectedAt: row.last_connected_at,
          })),
          connectedCount: connections.filter((row) => row.status === 'connected').length,
        },
        ai: {
          providers: aiProviderStatus,
          enabledCount: aiProviderStatus.filter((p) => p.enabled && p.keyConfigured).length,
        },
        security: {
          users: totals.users,
          activeSessions: activeSessions[0]?.count ?? 0,
        },
        recentActivity,
      });
    }),
  );

  return router;
}
