import socket
import json
import time
import random
import threading
from datetime import datetime, timezone
from pymodbus.server import StartTcpServer # type: ignore
from typing import Any
from pymodbus.datastore import (
    ModbusSequentialDataBlock, ModbusServerContext,
    ModbusDeviceContext
)

LOGSTASH_HOST = "127.0.0.1"
LOGSTASH_PORT = 5000
PLC_IP = "192.168.10.50"

def send_to_logstash(log_payload: dict[str, Any]):
    """Sends a JSON-formatted event directly to the Logstash UDP port."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        log_payload["@timestamp"] = (
            datetime.now(timezone.utc).
            isoformat().
            replace("+00:00", "Z")
        )
        log_payload["plc_ip"] = PLC_IP
        log_payload["environment"] = "OT_Zone_1"

        message = json.dumps(log_payload).encode("utf-8")
        sock.sendto(message, (LOGSTASH_HOST, LOGSTASH_PORT))
        sock.close()
        print(
            f"[SENT TO LOGSTASH] {log_payload['event_type']} - Severity: {log_payload['severity']}"
        )
    except Exception as e:
        print(f"Error sending log to Logstash: {e}")

def simulate_plc_events():
    """Generates continuous baseline PLC telemetry and occasional security anomalies."""
    actions = [
        "READ_HOLDING_REGISTERS",
        "READ_COILS",
        "WRITE_SINGLE_REGISTER",
        "WRITE_MULTIPLE_REGISTERS",
        "UNAUTHORIZED_WRITE_ATTEMPT",
        "PLC_STOP_COMMAND",
    ]

    known_engineers = ["192.168.10.12", "192.168.10.15"]
    suspicious_ips = ["10.0.0.88", "172.16.4.12"]

    print("--- Starting PLC Event Simulation Loop (Press Ctrl+C to stop) ---")
    try:
        while True:
            # Pick event type randomly (weighted towards normal operations)
            # event_choice = random.choices(actions, weights=[45, 30, 15, 5, 4, 1])[0]
            event_choice = random.choices(actions, weights=[16, 16, 16, 15, 18, 19])[0]

            # Ensure payload is always defined for type checkers/static analysis
            payload: dict[str, Any] = {}

            if event_choice in ["READ_HOLDING_REGISTERS", "READ_COILS"]:
                payload: dict[str, Any] = {
                    "event_type": "PLC_OPERATIONAL_READ",
                    "function_code": 3 if event_choice == "READ_HOLDING_REGISTERS" else 1,
                    "source_ip": random.choice(known_engineers),
                    "register_address": random.randint(40001, 40010),
                    "severity": "LOW",
                    "message": f"Normal PLC status query from operational workstation."
                }

            elif event_choice == "WRITE_SINGLE_REGISTER":
                payload = {
                    "event_type": "PLC_CONFIG_CHANGE",
                    "function_code": 6,
                    "source_ip": random.choice(known_engineers),
                    "register_address": 40002,
                    "value_written": random.randint(50, 100),
                    "severity": "MEDIUM",
                    "message": "Routine setpoint adjustment by authorized engineer."
                }

            elif event_choice == "WRITE_MULTIPLE_REGISTERS":
                payload = {
                    "event_type": "PLC_BATCH_UPDATE",
                    "function_code": 16,
                    "source_ip": random.choice(known_engineers),
                    "start_register": 40010,
                    "register_count": 5,
                    "value_written": [random.randint(10, 50) for _ in range(5)],
                    "severity": "MEDIUM",
                    "message": "Batch setpoint reconfiguration across multiple registers."
                }

            elif event_choice == "UNAUTHORIZED_WRITE_ATTEMPT":
                payload = {
                    "event_type": "OT_ANOMALY_UNAUTHORIZED_WRITE",
                    "function_code": 16,
                    "source_ip": random.choice(suspicious_ips),
                    "register_address": 40001,
                    "value_written": 9999,
                    "severity": "HIGH",
                    "message": "WARNING: Write command originated from an unapproved IT network IP."
                }

            elif event_choice == "PLC_STOP_COMMAND":
                payload = {
                    "event_type": "OT_CRITICAL_PLC_STATE_CHANGE",
                    "function_code": 14,
                    "source_ip": random.choice(suspicious_ips),
                    "severity": "CRITICAL",
                    "message": "ALERT: Remote STOP execution command sent to PLC datastore."
                }

            send_to_logstash(payload)
            time.sleep(random.uniform(2.0, 5.0))
    except KeyboardInterrupt:
        print("\nStopping PLC simulator...")

def start_modbus_server():
    try:
        """Initializes a local Modbus TCP server listening on port 5020"""
        store = ModbusDeviceContext(
            di=ModbusSequentialDataBlock(1, [0]*100),
            co=ModbusSequentialDataBlock(1, [0]*100),
            hr=ModbusSequentialDataBlock(1, [0]*100),
            ir=ModbusSequentialDataBlock(1, [0]*100)
        )

        context = ModbusServerContext(devices=store, single=True)

        print("Starting Modbus TCP server on port 5020...")
        StartTcpServer(context=context, address=("127.0.0.1", 5020))
    except Exception:
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    # Start Modbus server in a background thread
    server_thread = threading.Thread(
        target=start_modbus_server, 
        daemon=True
    )
    server_thread.start()

    # Run log simulator on the main thread
    simulate_plc_events()
