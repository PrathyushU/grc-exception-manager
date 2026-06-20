"""
Generate realistic sample data for GRC Exception Management System
600 records spanning April 2025 - April 2026
"""
import csv
import random
import uuid
from datetime import datetime, timedelta

random.seed(42)

start_range = datetime(2025, 4, 1)
end_range = datetime(2026, 4, 30)

EXCEPTION_TYPES = [
    "Admin/Root Access",
    "Firewall Rule Exception",
    "Encryption/Compliance Waiver",
    "Data Access Exception",
    "Development Environment Exception",
    "Third-Party Vendor Access",
    "Network Segmentation Bypass",
    "Privileged Account Exception",
]

DEPARTMENTS = [
    "IT Operations", "Finance", "HR", "Legal", "Compliance",
    "Engineering", "Marketing", "Sales", "Risk Management",
    "Security Operations", "DevOps", "Business Intelligence"
]

REQUESTERS = [
    "Alice Johnson", "Bob Smith", "Carol Davis", "David Wilson",
    "Emma Brown", "Frank Taylor", "Grace Lee", "Henry Martinez",
    "Iris Thompson", "Jack Anderson", "Karen White", "Liam Harris",
    "Mia Clark", "Noah Lewis", "Olivia Walker", "Paul Hall",
    "Quinn Allen", "Rachel Young", "Samuel King", "Tina Wright",
    "Uma Scott", "Victor Green", "Wendy Baker", "Xavier Nelson",
    "Yara Carter", "Zoe Mitchell"
]

APPROVERS = [
    "Chief Security Officer - Michael Reed",
    "IT Director - Sarah Chen",
    "Compliance Manager - James Porter",
    "Risk Officer - Anna Kowalski",
    "CISO Deputy - Robert Nguyen",
    "VP Engineering - Lisa Patel",
    "Head of Security - Tom Bradley"
]

SYSTEMS = [
    "SAP ERP", "Active Directory", "AWS Production", "Azure AD",
    "Core Banking System", "Payment Gateway", "CRM Platform",
    "Data Warehouse", "Internal Network", "Customer Portal",
    "Trading Platform", "Backup Systems", "VPN Infrastructure",
    "Email Gateway", "HR Management System", "Analytics Platform"
]

JUSTIFICATIONS = [
    "Business continuity requirement during system migration",
    "Temporary access needed for critical production fix",
    "Legacy system incompatible with current security controls",
    "Emergency response to client escalation",
    "Regulatory audit requirement - external auditor access",
    "Development environment setup for new project",
    "Third-party integration testing in progress",
    "Vendor maintenance window - requires elevated access",
    "Disaster recovery testing exercise",
    "Compliance testing for new security framework",
    "Business need - unable to apply standard control",
    "Emergency - temporary issue pending permanent fix",
    "Legacy issue - migration planned for Q3",
    "Critical client deliverable requires exception",
    "Project deadline constraint - security review deferred",
    "Interim measure while permanent solution is developed",
    "Operational necessity approved by management",
    "Regulatory requirement exemption approved by legal",
]

STATUSES = ["Active", "Expired", "Pending Review", "Revoked", "Under Renewal"]
RISK_LEVELS = ["Critical", "High", "Medium", "Low"]

def random_date(start, end):
    delta = end - start
    random_days = random.randint(0, delta.days)
    return start + timedelta(days=random_days)

def generate_exception_registry(n=600):
    records = []
    for i in range(1, n + 1):
        exc_type = random.choice(EXCEPTION_TYPES)
        dept = random.choice(DEPARTMENTS)
        requester = random.choice(REQUESTERS)
        approver = random.choice(APPROVERS)
        system = random.choice(SYSTEMS)
        justification = random.choice(JUSTIFICATIONS)

        # Assign risk level based on type
        if exc_type in ["Admin/Root Access", "Encryption/Compliance Waiver", "Privileged Account Exception"]:
            risk_level = random.choices(["Critical", "High"], weights=[60, 40])[0]
        elif exc_type in ["Firewall Rule Exception", "Data Access Exception", "Network Segmentation Bypass", "Third-Party Vendor Access"]:
            risk_level = random.choices(["High", "Medium"], weights=[50, 50])[0]
        else:
            risk_level = random.choices(["Medium", "Low"], weights=[60, 40])[0]

        created_date = random_date(start_range, end_range - timedelta(days=30))

        # Duration in days
        base_duration = random.choice([30, 60, 90, 180, 365])
        # Some exceptions are "temporary" but long-running
        if random.random() < 0.15:
            base_duration = random.randint(200, 400)  # long running

        expiry_date = created_date + timedelta(days=base_duration)
        last_reviewed = created_date + timedelta(days=random.randint(1, min(base_duration, 60)))

        renewal_count = random.choices([0, 1, 2, 3, 4], weights=[40, 30, 15, 10, 5])[0]

        # Determine status (with intentional anomalies)
        today = datetime(2026, 4, 30)
        if expiry_date < today:
            # Exception should be expired
            if random.random() < 0.25:
                status = "Active"  # ANOMALY: still active after expiry
            else:
                status = random.choice(["Expired", "Revoked"])
        elif random.random() < 0.08:
            status = "Pending Review"
        elif random.random() < 0.05:
            status = "Under Renewal"
        else:
            status = "Active"

        days_active = (today - created_date).days
        days_since_review = (today - last_reviewed).days

        records.append({
            "exception_id": f"EXC-{i:04d}",
            "exception_type": exc_type,
            "department": dept,
            "requester": requester,
            "approver": approver,
            "system_affected": system,
            "justification": justification,
            "risk_level": risk_level,
            "status": status,
            "created_date": created_date.strftime("%Y-%m-%d"),
            "expiry_date": expiry_date.strftime("%Y-%m-%d"),
            "last_reviewed": last_reviewed.strftime("%Y-%m-%d"),
            "renewal_count": renewal_count,
            "days_active": days_active,
            "days_since_last_review": days_since_review,
            "business_unit": dept,
            "approval_date": (created_date + timedelta(days=random.randint(1, 5))).strftime("%Y-%m-%d"),
            "is_recurring": random.choice([True, False]),
            "requires_mfa": random.choice([True, False]),
            "ticket_reference": f"ITSM-{random.randint(10000, 99999)}",
        })
    return records

def label_exceptions(records):
    labels = []
    today = datetime(2026, 4, 30)

    for rec in records:
        expiry = datetime.strptime(rec["expiry_date"], "%Y-%m-%d")
        created = datetime.strptime(rec["created_date"], "%Y-%m-%d")
        days_active = rec["days_active"]
        days_since_review = rec["days_since_last_review"]
        status = rec["status"]
        risk = rec["risk_level"]

        anomaly_type = "NORMAL"
        severity = "low"
        is_anomaly = False
        explanation = "Exception is within normal parameters."

        if status == "Active" and expiry < today:
            anomaly_type = "EXPIRED_ACTIVE_EXCEPTION"
            severity = "critical"
            is_anomaly = True
            explanation = f"Exception expired on {rec['expiry_date']} but is still marked Active. Immediate revocation required."
        elif risk == "Critical" and status == "Active":
            anomaly_type = "CRITICAL_RISK_EXCEPTION"
            severity = "high"
            is_anomaly = True
            explanation = f"Critical-risk exception is active. Requires immediate re-evaluation and senior approval."
        elif days_active > 180 and rec["renewal_count"] == 0 and status == "Active":
            anomaly_type = "LONG_RUNNING_EXCEPTION"
            severity = "high"
            is_anomaly = True
            explanation = f"Exception has been active for {days_active} days without renewal. Consider revoking or formally renewing."
        elif risk == "High" and days_active > 90 and days_since_review > 60 and status == "Active":
            anomaly_type = "HIGH_RISK_LONG_EXCEPTION"
            severity = "medium"
            is_anomaly = True
            explanation = f"High-risk exception active for {days_active} days with no review in {days_since_review} days."
        elif status == "Pending Review" and days_since_review > 30:
            anomaly_type = "STALLED_REVIEW"
            severity = "medium"
            is_anomaly = True
            explanation = f"Exception review has been pending for {days_since_review} days. Escalation required."

        labels.append({
            "exception_id": rec["exception_id"],
            "is_anomaly": is_anomaly,
            "anomaly_type": anomaly_type,
            "severity": severity,
            "explanation": explanation,
        })
    return labels

def write_csv(filename, records, fieldnames):
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(records)

if __name__ == "__main__":
    print("Generating exception registry (600 records)...")
    records = generate_exception_registry(600)

    registry_fields = list(records[0].keys())
    write_csv("sample_data/exception_registry.csv", records, registry_fields)
    print(f"  Saved sample_data/exception_registry.csv")

    print("Generating labels...")
    labels = label_exceptions(records)
    anomaly_count = sum(1 for l in labels if l["is_anomaly"])
    print(f"  Anomalies: {anomaly_count}/600 ({100*anomaly_count/600:.1f}%)")

    types = {}
    for l in labels:
        types[l["anomaly_type"]] = types.get(l["anomaly_type"], 0) + 1
    for t, c in sorted(types.items()):
        print(f"    {t}: {c}")

    label_fields = list(labels[0].keys())
    write_csv("sample_data/exception_labels.csv", labels, label_fields)
    print(f"  Saved sample_data/exception_labels.csv")
    print("Done!")
