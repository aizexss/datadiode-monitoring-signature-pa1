W,H=1240,780
o=[]
def t(x,y,s,size=11,anchor="start",fill="#222",weight="normal",style="normal"):
    s=s.replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")
    o.append(f'<text x="{x}" y="{y}" font-size="{size}" text-anchor="{anchor}" fill="{fill}" font-weight="{weight}" font-style="{style}">{s}</text>')
def box(x,y,w,h,title,lines,stroke="#333",fill="#fff",dash=False,tfill="#111"):
    d=' stroke-dasharray="6,4"' if dash else ''
    o.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="{fill}" stroke="{stroke}" stroke-width="1.5"{d}/>')
    n=len(lines); top=y+(h-(20+15*n))/2+15
    t(x+w/2,top,title,13.5,"middle",tfill,"bold")
    for i,l in enumerate(lines): t(x+w/2,top+20+15*i,l,11.5,"middle","#222")
def arrow(x1,y1,x2,y2,color="#333",dash=False,mk="a"):
    d=' stroke-dasharray="6,4"' if dash else ''
    o.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" stroke-width="1.6"{d} marker-end="url(#{mk})"/>')
G="#1b9e77"; R="#c62828"; B="#2a5d8f"
o.append(f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" font-family="Helvetica, Arial, sans-serif">')
o.append('<defs><marker id="a" markerWidth="10" markerHeight="8" refX="9" refY="4" orient="auto"><path d="M0,0 L10,4 L0,8 z" fill="#333"/></marker>'
         f'<marker id="g" markerWidth="10" markerHeight="8" refX="9" refY="4" orient="auto"><path d="M0,0 L10,4 L0,8 z" fill="{G}"/></marker></defs>')
o.append(f'<rect width="{W}" height="{H}" fill="#fff"/>')
o.append(f'<rect x="0" y="0" width="405" height="660" fill="#fff3f3"/>')
o.append(f'<rect x="425" y="0" width="{W-425}" height="660" fill="#f2f6fb"/>')
t(14,26,"UNTRUSTED",15,"start",R,"bold"); t(14,44,"OT side, one-way channel, operator network",11.5,"start",R)
t(440,26,"RECEIVER = the whole receiver host (trusted after verification)",15,"start",B,"bold")
t(440,44,"C3 is its entry: every frame is checked there before anything is stored (details in Fig. 2)",11.5,"start",B)
o.append(f'<line x1="415" y1="8" x2="415" y2="652" stroke="{R}" stroke-width="2.5" stroke-dasharray="10,7"/>')
t(422,92,"TB1",13,"start",R,"bold"); t(422,372,"TB2",13,"start",R,"bold")
# row 1
Y,Hh=110,104
box(15,Y,175,Hh,"TX gateway (Sender)",["edge of the OT network","C1 Packer: SHA-256,","Ed25519 signature","(private key stays here)"])
box(232,Y,163,Hh,"One-way channel",["C2 ChannelSim (seed)","drop, corrupt, dup,","reorder, forge"])
box(450,Y,175,Hh,"C3 Verifier",["receiver entry, verify()","recompute SHA-256,","Ed25519 with public","keys installed offline"])
box(675,Y,185,Hh,"C4 Store + C6 Window",["store.Store.apply()","replay window W = 64","FORWARD / DUPLICATE /","QUARANTINE + reason"])
# cylinder DB
x,y,w,h=905,Y,210,Hh
o.append(f'<path d="M{x},{y+12} a{w/2},12 0 0,0 {w},0 v{h-24} a{w/2},12 0 0,1 -{w},0 z" fill="#fff" stroke="#333" stroke-width="1.5"/>')
o.append(f'<path d="M{x},{y+12} a{w/2},12 0 0,1 {w},0" fill="none" stroke="#333" stroke-width="1.5"/>')
t(x+w/2,y+44,"SQLite database",13.5,"middle","#111","bold")
t(x+w/2,y+62,"records, decision_log",11.5,"middle"); t(x+w/2,y+77,"(written only by C4)",11.5,"middle")
cy=Y+Hh/2
arrow(190,cy,230,cy); arrow(395,cy,448,cy); arrow(625,cy,673,cy); arrow(860,cy,903,cy)
t(211,68,"signed frame:",11,"middle"); t(211,82,"header + SHA-256 +",11,"middle"); t(211,96,"payload + signature",11,"middle")
t(650,82,"verified frame,",11,"middle"); t(650,96,"or QUARANTINE",11,"middle")
t(882,82,"record +",11,"middle"); t(882,96,"decision, reason",11,"middle")
t(232,236,"raw frame bytes to C3",11,"start"); t(232,250,"(untrusted, crosses TB1)",11,"start",R)
o.append('<rect x="15" y="262" width="175" height="74" rx="8" fill="#fffdf2" stroke="#9a7b00" stroke-width="1.4" stroke-dasharray="4,3"/>')
t(102,282,"Plant (context)",13,"middle","#111","bold")
t(102,298,"PLC / RTU → SCADA,",11,"middle"); t(102,312,"historian; simulated",11,"middle"); t(102,326,"in run_demo (SIGNALS)",11,"middle")
arrow(102,262,102,Y+Hh+2)
t(110,236,"read (poll):",11,"start"); t(110,250,"OPC UA / IEC 104",11,"start")
# C7 container
o.append(f'<rect x="450" y="320" width="775" height="235" rx="12" fill="#eefaf5" stroke="{G}" stroke-width="2" stroke-dasharray="9,6"/>')
t(465,343,"C7 Data Quality Analysis (PA2, ADR-001 option B, ADR-002)",13.5,"start",G,"bold")
RY,RH=385,100
box(985,RY,225,RH,"C7a GapReader",["read_snapshot(),","read_quality_snapshot()","SQLite mode=ro (no writes)"],G,"#fff")
box(705,RY,220,RH,"C7b Gaps + C7d Quality",["analyze(), analyze_quality()","LOST / PENDING, freshness,","range, step, stuck, verdict"],G,"#fff")
box(470,RY,175,RH,"C7c /gaps, /quality",["api.route() → _gaps()","query validation,","source filter, JSON"],G,"#fff")
# DB -> C7a
arrow(1087,Y+Hh,1087,RY-2,G,mk="g")
for i,s in enumerate(["SELECT, read only:","records: ids, received_at, payload","TOO_OLD with verified label","rejected counts by reason"]):
    t(1077,250+15*i,s,11,"end")
# C7a -> C7b
arrow(985,435,927,435,G,mk="g"); t(955,425,"snapshot",11,"middle")
# C7c <-> C7b
arrow(645,418,703,418,G,mk="g"); arrow(705,455,647,455,G,mk="g")
t(675,408,"W, limits",11,"middle"); t(675,474,"report",11,"middle")
# Operator
box(200,380,170,90,"Operator",["HTTP client,","127.0.0.1 by default"])
arrow(370,410,468,410); arrow(470,448,372,448)
t(200,348,"GET /gaps | /quality",11,"start"); t(200,362,"?source= &max_gaps=",11,"start")
t(200,492,"JSON report; status",11,"start"); t(200,506,"200/400/404/405/500/503",11,"start")
t(200,522,"(crosses TB2)",11,"start",R)
# CLI inside receiver host, outside C7
box(470,585,330,58,"Operator CLI (local, no HTTP)",["gap_report | quality_report --db | run_demo --quality"],"#555","#fff",dash=True)
arrow(700,585,790,487,"#555",dash=True); arrow(760,585,1060,487,"#555",dash=True)
t(812,620,"calls C7a + C7b directly (no C7c)",11,"start","#555","normal","italic")
# threats + legend
th=["Threats (docs/threat_model.md): T1 forged ids → C7a input; T2 gap flood → C7b/C7c; T3 malformed query → C7c; T4 write through read path → C7a; T5 tampered DB rows → C7b;",
    "T6 replayed old epoch → C6/C7b; T7 disclosure → API; T8 wrong W → C7c/C7b; T9 wrong limits → C7d; T10 sender-written time → C7d freshness; T11 flood of findings → C7d/C7c;",
    "T12 false sensor flag → C7d; T13 rejected frames blamed on a claimed source → C7a/C7d (counted by reason only)."]
for i,s in enumerate(th): t(20,684+17*i,s,11.5)
ly=754
o.append(f'<rect x="20" y="{ly-11}" width="16" height="12" fill="#fff3f3" stroke="{R}"/>'); t(42,ly,"untrusted side",11.5)
o.append(f'<rect x="135" y="{ly-11}" width="16" height="12" fill="#fffdf2" stroke="#9a7b00" stroke-dasharray="3,2"/>'); t(157,ly,"plant context, simulated",11.5)
o.append(f'<rect x="305" y="{ly-11}" width="16" height="12" fill="#f2f6fb" stroke="{B}"/>'); t(327,ly,"receiver host: PA1 path, unchanged",11.5)
o.append(f'<rect x="535" y="{ly-11}" width="16" height="12" fill="#eefaf5" stroke="{G}"/>'); t(557,ly,"C7, new in PA2",11.5)
o.append(f'<line x1="660" y1="{ly-4}" x2="700" y2="{ly-4}" stroke="{R}" stroke-width="2.5" stroke-dasharray="8,5"/>'); t(708,ly,"trust boundary: everything crossing it is checked",11.5)
o.append(f'<line x1="995" y1="{ly-4}" x2="1035" y2="{ly-4}" stroke="#555" stroke-width="1.6" stroke-dasharray="6,4"/>'); t(1043,ly,"local call, no HTTP",11.5)
o.append('</svg>')
open(__import__('os').path.join(__import__('os').path.dirname(__file__),'..','fig_architecture.svg'),'w').write('\n'.join(o))
