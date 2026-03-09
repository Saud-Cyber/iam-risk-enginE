import json
from jinja2 import Environment, FileSystemLoader

def generate_dashboard(cis_data, org_kpis, attack_paths):
    # Load report
    with open("reports/report.json", "r") as f:
        report = json.load(f)

    # Calculate summary safely
    total_users = 0
    low = medium = high = critical = 0

    for data in report.values():
        # Skip anything that is not a dict (safety guard)
        if not isinstance(data, dict):
           continue

        total_users += 1
        level = data.get("level")

        if level == "Low":
            low += 1
        elif level == "Medium":
            medium += 1
        elif level == "High":
            high += 1
        elif level == "Critical":
            critical += 1

    # Load template
    env = Environment(loader=FileSystemLoader("templates"))
    env.filters["tojson"] = lambda value: json.dumps(value)
    template = env.get_template("dashboard_template.html")

    html_output = template.render(
    report=report,              # ← from JSON file
    total_users=total_users,
    low=low,
    medium=medium,
    high=high,
    critical=critical,
    cis_score=cis_data["cis_score"],
    cis_passed=cis_data["controls_passed"],
    cis_total=cis_data["total_controls"],
    org_kpis=org_kpis,
    attack_paths=attack_paths
    )

    # Save dashboard
    with open("reports/dashboard.html", "w", encoding="utf-8") as f:
        f.write(html_output)

    print("[✓] Dashboard Generated.")