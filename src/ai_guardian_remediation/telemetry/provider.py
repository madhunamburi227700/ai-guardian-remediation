"""
OpenTelemetry metrics provider.

Push-based: metrics are exported to an OTel Collector via OTLP/gRPC.
Export interval and endpoint are read from config.Settings — single
source of truth for all configuration.

Feature flag:
  Set TELEMETRY_ENABLED=false in .env or Kubernetes secret to disable
  metrics export entirely. JSON logging always remains active.
"""

import logging
from dataclasses import dataclass, field
from typing import Optional

from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader
from opentelemetry.sdk.resources import Resource, SERVICE_NAME, SERVICE_VERSION
from opentelemetry.exporter.otlp.proto.grpc.metric_exporter import OTLPMetricExporter

from ai_guardian_remediation.config import Settings

logger = logging.getLogger(__name__)


@dataclass
class Config:
    service_name:    str
    service_version: str
    # Reads from Settings.TELEMETRY_ENABLED — controlled by env var
    enabled:         bool = field(default_factory=lambda: Settings.TELEMETRY_ENABLED)


@dataclass
class Provider:
    enabled:        bool                    = False
    meter_provider: Optional[MeterProvider] = field(default=None, repr=False)


_global_provider: Optional[Provider] = None


def initialize(cfg: Config) -> Provider:
    """
    Boot the OTel MeterProvider and wire up the OTLP exporter.
    Called once inside the FastAPI lifespan startup block.

    If cfg.enabled is False (TELEMETRY_ENABLED=false), returns a
    disabled Provider — no metrics are exported, service runs normally.
    """
    global _global_provider

    if not cfg.enabled:
        logger.info("Telemetry disabled — metrics export skipped (TELEMETRY_ENABLED=false)")
        _global_provider = Provider(enabled=False)
        return _global_provider

    try:
        resource = Resource.create({
            SERVICE_NAME:    cfg.service_name,
            SERVICE_VERSION: cfg.service_version,
        })

        exporter = OTLPMetricExporter(
            endpoint=Settings.OTEL_ENDPOINT,
            insecure=True,  # TLS off for internal cluster traffic
        )

        reader = PeriodicExportingMetricReader(
            exporter,
            export_interval_millis=Settings.OTEL_INTERVAL_MS,
        )

        meter_provider = MeterProvider(resource=resource, metric_readers=[reader])

        _global_provider = Provider(enabled=True, meter_provider=meter_provider)
        logger.info(
            "OTel metrics initialised",
            extra={
                "service":     cfg.service_name,
                "version":     cfg.service_version,
                "endpoint":    Settings.OTEL_ENDPOINT,
                "interval_ms": Settings.OTEL_INTERVAL_MS,
            },
        )
        return _global_provider

    except Exception as exc:
        logger.error(f"Failed to initialise OTel metrics provider: {exc}")
        raise


def get_provider() -> Optional[Provider]:
    return _global_provider


def shutdown() -> None:
    """
    Flush buffered metrics and shut down the exporter cleanly.
    Called inside the FastAPI lifespan shutdown block.
    """
    global _global_provider

    if _global_provider is None or not _global_provider.enabled:
        return

    if _global_provider.meter_provider:
        _global_provider.meter_provider.shutdown()
        logger.info("OTel MeterProvider shutdown complete — all metrics flushed")