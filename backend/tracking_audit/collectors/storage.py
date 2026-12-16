from __future__ import annotations

from typing import Any

from backend.tracking_audit.models import StorageReport


class StorageCollector:
    async def collect(
        self,
        page: Any,
        *,
        mutation_count: int = 0,
    ) -> StorageReport:
        snapshot = await page.evaluate(
            """
            async () => {
              async function indexedDbCount() {
                if (!("indexedDB" in window) || !indexedDB.databases) {
                  return 0;
                }
                try {
                  const databases = await indexedDB.databases();
                  return Array.isArray(databases) ? databases.length : 0;
                } catch (_error) {
                  return 0;
                }
              }

              async function cacheCount() {
                if (!("caches" in window)) {
                  return 0;
                }
                try {
                  const keys = await caches.keys();
                  return Array.isArray(keys) ? keys.length : 0;
                } catch (_error) {
                  return 0;
                }
              }

              let localStorageCount = 0;
              let sessionStorageCount = 0;

              try {
                localStorageCount = window.localStorage.length || 0;
              } catch (_error) {}

              try {
                sessionStorageCount = window.sessionStorage.length || 0;
              } catch (_error) {}

              return {
                local_storage_count: localStorageCount,
                session_storage_count: sessionStorageCount,
                indexed_db_database_count: await indexedDbCount(),
                cache_storage_count: await cacheCount()
              };
            }
            """
        )

        return StorageReport(
            local_storage_count=int(snapshot.get("local_storage_count") or 0),
            session_storage_count=int(snapshot.get("session_storage_count") or 0),
            indexed_db_database_count=int(snapshot.get("indexed_db_database_count") or 0),
            cache_storage_count=int(snapshot.get("cache_storage_count") or 0),
            mutation_count=max(0, int(mutation_count or 0)),
        )
