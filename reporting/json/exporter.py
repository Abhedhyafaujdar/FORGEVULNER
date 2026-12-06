from reporting.models import ScanReport


def export_json(report: ScanReport) -> str:
    """Serialize a ScanReport to formatted JSON."""
    return report.model_dump_json(indent=2)
