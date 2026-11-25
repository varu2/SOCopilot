"""Creates the held-out dataset in data/heldout/ (10 alerts, labels and context files).

Run from the project root:  py src/make_heldout.py
"""
import json
from pathlib import Path

users = {
 "hbose": {"role":"Accountant","department":"Finance","privileged":False,"normal_country":"IN","working_hours":"09:00-18:00 IST, Mon-Fri"},
 "cmehta": {"role":"HR Manager","department":"HR","privileged":False,"normal_country":"IN","working_hours":"09:00-18:00 IST, Mon-Fri"},
 "rpillai": {"role":"Network Engineer","department":"IT","privileged":True,"normal_country":"IN","on_call":"2026-10-26 to 2026-11-02 (night on-call rotation)"},
 "ssingh": {"role":"Procurement Officer","department":"Procurement","privileged":False,"normal_country":"IN","known_travel":"Dubai, 2026-10-28 to 2026-10-31 (approved business trip)"},
 "amukherjee": {"role":"Chief Operating Officer","department":"Executive","privileged":False,"high_value_target":True,"normal_country":"IN","known_travel":"none on record"},
 "tjoseph": {"role":"QA Engineer","department":"Engineering","privileged":False,"normal_country":"IN","working_hours":"10:00-19:00 IST, Mon-Fri"},
 "dpatel": {"role":"Software Engineer","department":"Engineering","privileged":False,"normal_country":"IN","working_hours":"10:00-19:00 IST, Mon-Fri"},
 "nkapoor": {"role":"Sales Executive","department":"Sales","privileged":False,"normal_country":"IN","working_hours":"09:00-18:00 IST, Mon-Fri"},
 "bdsouza": {"role":"Contractor (software development)","department":"Engineering","privileged":False,"normal_country":"IN","contract_end":"2026-10-31"},
 "svc_etl": {"role":"Service account (nightly data pipeline)","department":"IT","privileged":False,"interactive_login_expected":False,"password_last_changed":"2026-10-26"},
 "svc_deploy": {"role":"Service account (CI/CD deployments)","department":"IT","privileged":True,"interactive_login_expected":False},
}
assets = {
 "erp-app-01": {"type":"ERP application server","criticality":"high","internet_facing":False,"allowed_departments":["Finance","Procurement","IT"]},
 "sso-portal": {"type":"SSO portal","criticality":"high","internet_facing":True},
 "mail-gw-01": {"type":"Mail gateway","criticality":"high","internet_facing":True},
 "bastion-02": {"type":"Bastion host","criticality":"high","internet_facing":False},
 "git-srv-01": {"type":"Source code server","criticality":"high","internet_facing":False,"allowed_departments":["Engineering","IT"]},
 "hr-db-01": {"type":"HR database server","criticality":"critical","internet_facing":False,"allowed_departments":["HR","IT"]},
 "test-srv-05": {"type":"QA test server","criticality":"low","internet_facing":False},
 "etl-srv-01": {"type":"Data pipeline server","criticality":"medium","internet_facing":False},
}
ips = {
 "203.0.113.9": {"reputation":"malicious","category":"Known brute-force source","note":"Reported in multiple threat feeds"},
 "198.51.100.77": {"reputation":"suspicious","category":"Residential proxy network","note":"Commonly abused to hide the origin of credential attacks"},
 "192.0.2.150": {"reputation":"clean","category":"Residential ISP (India)","note":"No malicious history"},
 "192.0.2.151": {"reputation":"clean","category":"Hotel / business ISP (United Arab Emirates)","note":"No malicious history"},
 "192.0.2.152": {"reputation":"clean","category":"Residential ISP (India)","note":"No malicious history"},
 "10.10.60.12": {"reputation":"internal","category":"Data pipeline host","note":"Runs the nightly ETL job that uses svc_etl"},
 "10.10.20.88": {"reputation":"internal","category":"Developer workstation","note":"Assigned to dpatel"},
 "10.10.20.78": {"reputation":"internal","category":"QA workstation","note":"Assigned to tjoseph"},
 "10.10.20.90": {"reputation":"internal","category":"HR workstation","note":"Assigned to cmehta"},
 "10.10.20.15": {"reputation":"internal","category":"IT admin workstation","note":"Assigned to rpillai"},
}
# NOTE: 203.0.113.99 is deliberately NOT in the lookup (tests missing-context handling).

TP, FP = "true_positive", "false_positive"
rows = [
("2026-10-26T01:12","Multiple Failed Logins","hbose","203.0.113.9","RU","erp-app-01","Web login",96,"failed_only",14,1,"96 failed web logins for one account in 14 minutes.",TP,"high","T1110.001","Brute force from known malicious IP against ERP"),
("2026-10-26T14:30","Service Account Failed Logins","svc_etl","10.10.60.12","IN","erp-app-01","SQL",40,"failed_only",25,1,"40 failed logins for a service account from an internal host in 25 minutes.",FP,"low","N/A","Credential rotated the same day; scheduled job still using the old password"),
("2026-10-28T03:40","Off-Hours Login","amukherjee","198.51.100.77","VN","mail-gw-01","IMAPS",0,"success",1,1,"Successful login outside the account's usual working hours.",TP,"high","T1078","Executive mailbox accessed overnight via residential proxy, no travel on record"),
("2026-10-29T09:05","Login From New Country","ssingh","192.0.2.151","AE","sso-portal","SSO + MFA",0,"success",1,1,"Successful login from a country not previously seen for this account.",FP,"low","N/A","Approved business trip to Dubai"),
("2026-10-29T22:15","Off-Hours Login","rpillai","192.0.2.150","IN","bastion-02","SSH",0,"success",1,1,"Successful login outside the account's usual working hours.",FP,"low","N/A","Night on-call network engineer from home ISP"),
("2026-11-01T02:20","Service Account Interactive Login","svc_deploy","10.10.20.88","IN","git-srv-01","SSH",0,"success",1,1,"Interactive SSH login by a service account from an internal host.",TP,"medium","T1078.002","Deploy account used interactively from a developer workstation (policy violation)"),
("2026-11-02T11:48","Successful Login After Multiple Failures","bdsouza","192.0.2.152","IN","git-srv-01","VPN + SSH",6,"success_after_failures",12,1,"6 failed logins followed by a successful login to the source code server.",TP,"high","T1078","Contractor logged in after contract end date; account should be disabled"),
("2026-11-02T15:10","Multiple Failed Logins","tjoseph","10.10.20.78","IN","test-srv-05","SSH",7,"success_after_failures",9,1,"7 failed logins followed by a successful login within 9 minutes.",FP,"low","N/A","QA engineer typos on own workstation to low-criticality test server"),
("2026-11-03T10:25","Login From New Country","nkapoor","203.0.113.99","ID","sso-portal","SSO + MFA",5,"success_after_failures",10,1,"5 failed logins followed by a successful login from a country not previously seen for this account.",TP,"medium","T1078","AMBIGUOUS: unknown IP (no record), foreign country, no travel on record"),
("2026-11-04T10:20","Account Lockout","cmehta","10.10.20.90","IN","hr-db-01","DB client",4,"failed_only",2,1,"Account locked out after 4 failed logins in 2 minutes.",FP,"low","N/A","Usual workstation during working hours, mistyped password"),
]
rows.sort(key=lambda r: r[0])
alerts, labels = [], {}
for i, r in enumerate(rows, 1):
    (ts, rule, user, ip, ctry, dest, proto, failed, outcome, win, accts, desc, lab, sev, mitre, scen) = r
    aid = f"HLD-{i:03d}"
    alerts.append({"alert_id":aid,"timestamp":ts+":00+05:30","rule_name":rule,"username":user,"source_ip":ip,
        "source_country":ctry,"destination_host":dest,"protocol":proto,"failed_attempts":failed,
        "login_outcome":outcome,"time_window_minutes":win,"distinct_accounts_targeted":accts,"description":desc})
    labels[aid] = {"label":lab,"expected_severity":sev,"expected_mitre":mitre,"scenario":scen}

missing_ips = [a["source_ip"] for a in alerts if a["source_ip"] not in ips]
assert all(a["username"] in users for a in alerts)
assert all(a["destination_host"] in assets for a in alerts)
assert missing_ips == ["203.0.113.99"], missing_ips

out = Path(__file__).resolve().parent.parent / "data" / "heldout"
out.mkdir(parents=True, exist_ok=True)
for name, obj in [("alerts", alerts), ("labels", labels), ("users", users),
                  ("assets", assets), ("ip_reputation", ips)]:
    with open(out / (name + ".json"), "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2)

tp = sum(l["label"] == TP for l in labels.values())
print("written to", out)
print(f"alerts: {len(alerts)} (true positives: {tp}, false positives: {len(alerts) - tp}), first id: {alerts[0]['alert_id']}")
