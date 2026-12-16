from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from backend.tracking_audit.models import (
    FingerprintEventRecord,
    PermissionEvent,
    ScanPhase,
)


@dataclass
class HookEventCollection:
    fingerprinting: list[FingerprintEventRecord] = field(default_factory=list)
    storage_mutation_count: int = 0
    background: list[dict[str, str | None]] = field(default_factory=list)
    permissions: list[PermissionEvent] = field(default_factory=list)


def build_tracking_audit_init_script(
    max_value_length: int = 2_048,
) -> str:
    del max_value_length
    return """
(() => {
  if (window.__trackingAuditHooksInstalled) {
    return;
  }

  Object.defineProperty(window, "__trackingAuditHooksInstalled", {
    value: true,
    configurable: false
  });

  const state = {
    fingerprinting: [],
    storage_mutation_count: 0,
    background: [],
    permissions: []
  };

  Object.defineProperty(window, "__trackingAuditGetEvents", {
    value: () => JSON.parse(JSON.stringify(state)),
    configurable: false
  });

  function pushFingerprint(api) {
    try {
      state.fingerprinting.push({ api });
    } catch (_error) {}
  }

  function pushBackground(kind, endpoint) {
    try {
      state.background.push({
        kind,
        endpoint: endpoint === undefined || endpoint === null ? null : String(endpoint)
      });
    } catch (_error) {}
  }

  function pushPermission(permissionType) {
    try {
      state.permissions.push({ permission_type: permissionType });
    } catch (_error) {}
  }

  function bumpStorageCount() {
    state.storage_mutation_count += 1;
  }

  function patchMethod(target, name, api) {
    if (!target || !target[name] || target[name].__trackingAuditPatched) {
      return;
    }
    const original = target[name];
    const patched = function(...args) {
      pushFingerprint(api);
      return Reflect.apply(original, this, args);
    };
    Object.defineProperty(patched, "__trackingAuditPatched", { value: true });
    target[name] = patched;
  }

  function patchGetter(target, name, api) {
    if (!target) {
      return;
    }
    const descriptor = Object.getOwnPropertyDescriptor(target, name);
    if (!descriptor || !descriptor.get || descriptor.get.__trackingAuditPatched) {
      return;
    }
    const originalGet = descriptor.get;
    const patchedGet = function() {
      pushFingerprint(api);
      return Reflect.apply(originalGet, this, []);
    };
    Object.defineProperty(patchedGet, "__trackingAuditPatched", { value: true });
    Object.defineProperty(target, name, { ...descriptor, get: patchedGet });
  }

  function patchConstructor(name, api) {
    const Original = window[name];
    if (!Original || Original.__trackingAuditPatched) {
      return;
    }
    const Wrapped = function(...args) {
      pushFingerprint(api);
      return Reflect.construct(Original, args, new.target || Wrapped);
    };
    Object.setPrototypeOf(Wrapped, Original);
    Wrapped.prototype = Original.prototype;
    Object.defineProperty(Wrapped, "__trackingAuditPatched", { value: true });
    try {
      Object.defineProperty(window, name, { value: Wrapped, writable: true, configurable: true });
    } catch (_error) {
      window[name] = Wrapped;
    }
  }

  function patchPermissionMethod(target, name, permissionType) {
    if (!target || !target[name] || target[name].__trackingAuditPatched) {
      return;
    }
    const original = target[name];
    const patched = function(...args) {
      pushPermission(permissionType);
      return Reflect.apply(original, this, args);
    };
    Object.defineProperty(patched, "__trackingAuditPatched", { value: true });
    target[name] = patched;
  }

  patchMethod(window.HTMLCanvasElement && window.HTMLCanvasElement.prototype, "toDataURL", "canvas.toDataURL");
  patchMethod(window.CanvasRenderingContext2D && window.CanvasRenderingContext2D.prototype, "getImageData", "canvas.getImageData");
  patchMethod(window.WebGLRenderingContext && window.WebGLRenderingContext.prototype, "getParameter", "webgl.getParameter");
  patchMethod(window.WebGL2RenderingContext && window.WebGL2RenderingContext.prototype, "getParameter", "webgl2.getParameter");

  patchConstructor("AudioContext", "audio.AudioContext");
  patchConstructor("webkitAudioContext", "audio.webkitAudioContext");
  patchConstructor("OfflineAudioContext", "audio.OfflineAudioContext");
  patchConstructor("webkitOfflineAudioContext", "audio.webkitOfflineAudioContext");
  patchConstructor("RTCPeerConnection", "webrtc.RTCPeerConnection");
  patchConstructor("webkitRTCPeerConnection", "webrtc.webkitRTCPeerConnection");

  const navigatorPrototype = window.Navigator && window.Navigator.prototype;
  patchGetter(navigatorPrototype, "hardwareConcurrency", "hardware.hardwareConcurrency");
  patchGetter(navigatorPrototype, "deviceMemory", "hardware.deviceMemory");

  if (window.navigator && window.navigator.sendBeacon && !window.navigator.sendBeacon.__trackingAuditPatched) {
    const originalSendBeacon = window.navigator.sendBeacon;
    const patchedSendBeacon = function(url, data) {
      pushBackground("sendBeacon", url);
      return Reflect.apply(originalSendBeacon, this, [url, data]);
    };
    Object.defineProperty(patchedSendBeacon, "__trackingAuditPatched", { value: true });
    window.navigator.sendBeacon = patchedSendBeacon;
  }

  if (window.fetch && !window.fetch.__trackingAuditPatched) {
    const originalFetch = window.fetch;
    const patchedFetch = function(input, init) {
      if (Boolean(init && init.keepalive)) {
        const endpoint = typeof input === "string" ? input : (input && input.url);
        pushBackground("fetch_keepalive", endpoint);
      }
      return Reflect.apply(originalFetch, this, [input, init]);
    };
    Object.defineProperty(patchedFetch, "__trackingAuditPatched", { value: true });
    window.fetch = patchedFetch;
  }

  if (window.Storage && window.Storage.prototype) {
    const originalSetItem = window.Storage.prototype.setItem;
    const originalRemoveItem = window.Storage.prototype.removeItem;
    const originalClear = window.Storage.prototype.clear;

    if (originalSetItem && !originalSetItem.__trackingAuditPatched) {
      const patchedSetItem = function(key, value) {
        bumpStorageCount();
        return Reflect.apply(originalSetItem, this, [key, value]);
      };
      Object.defineProperty(patchedSetItem, "__trackingAuditPatched", { value: true });
      window.Storage.prototype.setItem = patchedSetItem;
    }

    if (originalRemoveItem && !originalRemoveItem.__trackingAuditPatched) {
      const patchedRemoveItem = function(key) {
        bumpStorageCount();
        return Reflect.apply(originalRemoveItem, this, [key]);
      };
      Object.defineProperty(patchedRemoveItem, "__trackingAuditPatched", { value: true });
      window.Storage.prototype.removeItem = patchedRemoveItem;
    }

    if (originalClear && !originalClear.__trackingAuditPatched) {
      const patchedClear = function() {
        bumpStorageCount();
        return Reflect.apply(originalClear, this, []);
      };
      Object.defineProperty(patchedClear, "__trackingAuditPatched", { value: true });
      window.Storage.prototype.clear = patchedClear;
    }
  }

  if (navigator.geolocation) {
    patchPermissionMethod(navigator.geolocation, "getCurrentPosition", "geolocation");
    patchPermissionMethod(navigator.geolocation, "watchPosition", "geolocation");
  }
  if (window.Notification) {
    patchPermissionMethod(window.Notification, "requestPermission", "notifications");
  }
  if (navigator.mediaDevices) {
    patchPermissionMethod(navigator.mediaDevices, "getUserMedia", "media");
  }
  if (navigator.clipboard) {
    patchPermissionMethod(navigator.clipboard, "read", "clipboard");
    patchPermissionMethod(navigator.clipboard, "readText", "clipboard");
    patchPermissionMethod(navigator.clipboard, "write", "clipboard");
    patchPermissionMethod(navigator.clipboard, "writeText", "clipboard");
  }

  ["AmbientLightSensor", "Accelerometer", "Gyroscope", "Magnetometer"].forEach((name) => {
    const Original = window[name];
    if (!Original || Original.__trackingAuditPatched) {
      return;
    }
    const Wrapped = function(...args) {
      pushPermission("sensors");
      return Reflect.construct(Original, args, new.target || Wrapped);
    };
    Object.setPrototypeOf(Wrapped, Original);
    Wrapped.prototype = Original.prototype;
    Object.defineProperty(Wrapped, "__trackingAuditPatched", { value: true });
    try {
      Object.defineProperty(window, name, { value: Wrapped, writable: true, configurable: true });
    } catch (_error) {
      window[name] = Wrapped;
    }
  });
})();
"""


async def collect_hook_events(
    page: Any,
    *,
    phase: ScanPhase = ScanPhase.INITIAL_VISIT,
) -> HookEventCollection:
    events = await page.evaluate(
        """() => {
            if (!window.__trackingAuditGetEvents) {
                return {
                    fingerprinting: [],
                    storage_mutation_count: 0,
                    background: [],
                    permissions: []
                };
            }
            return window.__trackingAuditGetEvents();
        }"""
    )

    return HookEventCollection(
        fingerprinting=[
            FingerprintEventRecord(api=str(event.get("api", "")), phase=phase)
            for event in events.get("fingerprinting", [])
            if event.get("api")
        ],
        storage_mutation_count=max(0, int(events.get("storage_mutation_count") or 0)),
        background=[
            {
                "kind": str(event.get("kind", "")),
                "endpoint": None if event.get("endpoint") is None else str(event.get("endpoint")),
            }
            for event in events.get("background", [])
            if event.get("kind")
        ],
        permissions=[
            PermissionEvent(
                permission_type=str(event.get("permission_type", "")),
                phase=phase,
            )
            for event in events.get("permissions", [])
            if event.get("permission_type")
        ],
    )


def _analyze_script_content(content: str) -> dict[str, Any]:
    return {
        "has_eval": bool(re.search(r"\beval\s*\(", content)),
        "has_function_constructor": bool(
            re.search(r"\bnew\s+Function\s*\(|\bFunction\s*\(", content)
        ),
        "has_document_write": bool(re.search(r"\bdocument\s*\.\s*write\s*\(", content)),
    }
