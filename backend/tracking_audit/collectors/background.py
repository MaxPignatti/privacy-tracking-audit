from __future__ import annotations

from typing import Any

from backend.tracking_audit.models import (
    BackgroundTrackingEvent,
    NetworkRequestRecord,
    PartyType,
    ScanPhase,
)
from backend.tracking_audit.utils import hostname_from_url, same_registrable_domain


class BackgroundTrackingCollector:
    async def collect(
        self,
        page: Any,
        *,
        hook_events: list[dict[str, str | None]],
        network_requests: list[NetworkRequestRecord],
        phase: ScanPhase,
    ) -> list[BackgroundTrackingEvent]:
        target_host = hostname_from_url(getattr(page, "url", "") or "")
        dom_events = await page.evaluate(
            """
            () => {
              function hidden(element) {
                const style = window.getComputedStyle(element);
                const rect = element.getBoundingClientRect();
                return style.display === "none" ||
                  style.visibility === "hidden" ||
                  style.opacity === "0" ||
                  rect.width === 0 ||
                  rect.height === 0;
              }
              const iframes = Array.from(document.querySelectorAll("iframe")).map((iframe) => ({
                kind: "hidden_iframe",
                endpoint: iframe.src || null,
                hidden: hidden(iframe)
              })).filter((item) => item.hidden);

              function numericAttribute(element, name) {
                const value = Number(element.getAttribute(name));
                return Number.isFinite(value) ? value : null;
              }

              function pixelLikeDimension(...values) {
                return values.some((value) => Number(value) > 0 && Number(value) <= 1);
              }

              const pixels = Array.from(document.querySelectorAll("img")).map((image) => {
                const rect = image.getBoundingClientRect();
                const width = image.naturalWidth || rect.width || numericAttribute(image, "width");
                const height = image.naturalHeight || rect.height || numericAttribute(image, "height");
                return {
                  kind: "tracking_pixel",
                  endpoint: image.currentSrc || image.src || null,
                  width,
                  height,
                  natural_width: image.naturalWidth || null,
                  natural_height: image.naturalHeight || null,
                  rendered_width: rect.width,
                  rendered_height: rect.height
                };
              }).filter((item) => item.endpoint &&
                !String(item.endpoint).toLowerCase().split("?")[0].endsWith(".svg") &&
                pixelLikeDimension(item.natural_width, item.rendered_width, item.width) &&
                pixelLikeDimension(item.natural_height, item.rendered_height, item.height)
              );

              return iframes.concat(pixels);
            }
            """
        )

        records = [
            BackgroundTrackingEvent(
                kind=str(item["kind"]),
                party=_party_for_endpoint(item.get("endpoint"), target_host),
                phase=phase,
            )
            for item in hook_events
            if item.get("kind")
        ]
        records.extend(
            BackgroundTrackingEvent(
                kind=str(item.get("kind")),
                party=_party_for_endpoint(item.get("endpoint"), target_host),
                phase=phase,
            )
            for item in dom_events
            if item.get("kind")
        )
        records.extend(_network_tracking_pixels(network_requests, phase))
        return _dedupe(records)


def _network_tracking_pixels(
    network_requests: list[NetworkRequestRecord],
    phase: ScanPhase,
) -> list[BackgroundTrackingEvent]:
    records: list[BackgroundTrackingEvent] = []
    for request in network_requests:
        if request.resource_type != "image":
            continue
        if any(key in request.query_params for key in ("uid", "cid", "tid", "pixel", "beacon")):
            records.append(
                BackgroundTrackingEvent(
                    kind="tracking_pixel",
                    party=request.party,
                    phase=phase,
                )
            )
    return records


def _dedupe(records: list[BackgroundTrackingEvent]) -> list[BackgroundTrackingEvent]:
    grouped: dict[tuple[str, PartyType | None, ScanPhase], BackgroundTrackingEvent] = {}
    for record in records:
        key = (record.kind, record.party, record.phase)
        if key not in grouped:
            grouped[key] = BackgroundTrackingEvent(
                kind=record.kind,
                count=max(1, int(record.count or 1)),
                party=record.party,
                phase=record.phase,
            )
            continue
        grouped[key].count += max(1, int(record.count or 1))
    return list(grouped.values())


def _party_for_endpoint(endpoint: str | None, target_host: str) -> PartyType:
    endpoint_host = hostname_from_url(endpoint or "")
    if target_host and endpoint_host and same_registrable_domain(endpoint_host, target_host):
        return PartyType.FIRST_PARTY
    if endpoint and endpoint.startswith("/"):
        return PartyType.FIRST_PARTY
    return PartyType.THIRD_PARTY
