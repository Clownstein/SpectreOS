#!/usr/bin/env python3
import json

print(json.dumps({"events": [{
    "event_type": "modules.restricted.observation",
    "severity": "info",
    "summary": "Restricted example probe completed locally",
    "details": "sample module output mediated by SPECTRE"
}]}))
