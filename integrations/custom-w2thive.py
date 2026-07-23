#!/var/ossec/framework/python/bin/python3
"""
custom-w2thive.py — Wazuh -> TheHive 5 integration (thehive4py v2 API).
argv[1]=alert file, argv[2]=api key, argv[3]=hook url (passed by integratord).
"""
import json
import sys
import uuid
import logging

from thehive4py import TheHiveApi

# Only forward Wazuh alerts at or above this level. Keep in sync with <level> in ossec.conf.
LVL_THRESHOLD = 7

LOG_FILE = "/var/ossec/logs/integrations.log"
logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s w2thive %(levelname)s %(message)s",
)


def wazuh_level_to_severity(level):
    if level >= 12:
        return 4
    if level >= 9:
        return 3
    if level >= 6:
        return 2
    return 1


def build_observables(alert):
    obs = []
    data = alert.get("data", {})
    agent = alert.get("agent", {})
    if data.get("srcip"):
        obs.append({"dataType": "ip", "data": data["srcip"], "message": "source IP"})
    if data.get("dstip"):
        obs.append({"dataType": "ip", "data": data["dstip"], "message": "destination IP"})
    if agent.get("ip"):
        obs.append({"dataType": "ip", "data": agent["ip"], "message": "affected agent IP"})
    if agent.get("name"):
        obs.append({"dataType": "hostname", "data": agent["name"], "message": "affected host"})
    if data.get("srcuser"):
        obs.append({"dataType": "other", "data": data["srcuser"], "message": "source user"})
    return obs


def build_tags(alert):
    tags = ["wazuh"]
    agent = alert.get("agent", {})
    if agent.get("name"):
        tags.append("agent:" + agent["name"])
    mitre = alert.get("rule", {}).get("mitre", {})
    for tid in mitre.get("id", []):
        tags.append(tid)
    for tactic in mitre.get("tactic", []):
        tags.append(tactic)
    return tags


def main():
    alert_file = sys.argv[1]
    api_key = sys.argv[2]
    hook_url = sys.argv[3].rstrip("/")

    with open(alert_file, "r") as f:
        alert = json.load(f)

    rule = alert.get("rule", {})
    level = int(rule.get("level", 0))
    if level < LVL_THRESHOLD:
        return

    agent_name = alert.get("agent", {}).get("name", "unknown")
    description = (
        f"**Wazuh rule {rule.get('id')}** (level {level})\n\n"
        f"{rule.get('description', 'No description')}\n\n"
        f"**Agent:** {agent_name}\n\n"
        f"```\n{str(alert.get('full_log', ''))[:2000]}\n```"
    )

    input_alert = {
        "type": "wazuh_alert",
        "source": "wazuh",
        "sourceRef": f"wazuh-{rule.get('id', '0')}-{uuid.uuid4().hex[:8]}",
        "title": f"[Wazuh] {rule.get('description', 'Alert')}",
        "description": description,
        "severity": wazuh_level_to_severity(level),
        "tags": build_tags(alert),
        "observables": build_observables(alert),
    }

    hive = TheHiveApi(url=hook_url, apikey=api_key)
    created = hive.alert.create(alert=input_alert)
    logging.info("Created TheHive alert %s from Wazuh rule %s",
                 created.get("_id"), rule.get("id"))


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        logging.error("w2thive failed: %s", e)
        sys.exit(1)
