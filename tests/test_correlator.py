import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from aegis.correlator import correlate_incident, parse_log_lines  # noqa: E402


class TestAegisCorrelator(unittest.TestCase):
    def test_correlates_mixed_it_netops_ot_attack_chain(self) -> None:
        log_path = Path(__file__).resolve().parents[1] / "samples" / "mixed_soc_ot.log"
        events = parse_log_lines(log_path.read_text(encoding="utf-8").splitlines())
        dossier = correlate_incident(events, incident_id="TEST-001")

        self.assertEqual(dossier.event_count, 7)
        self.assertEqual(dossier.overall_severity, "CRITICAL")
        self.assertIn("T1110", dossier.mitre_techniques)
        self.assertIn("T1562", dossier.mitre_techniques)
        self.assertIn("ICS-T0855", dossier.mitre_techniques)
        self.assertIn("ICS-T0816", dossier.mitre_techniques)
        self.assertGreaterEqual(len(dossier.containment_actions), 3)


if __name__ == "__main__":
    unittest.main()
