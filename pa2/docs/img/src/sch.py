W,H=960,450
o=[]
def t(x,y,s,size=11,anchor="start",fill="#222",weight="normal"):
    s=s.replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")
    o.append(f'<text x="{x}" y="{y}" font-size="{size}" text-anchor="{anchor}" fill="{fill}" font-weight="{weight}">{s}</text>')
def box(x,y,w,h,title,lines,stroke,fill):
    o.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="{fill}" stroke="{stroke}" stroke-width="1.4"/>')
    n=len(lines); top=y+(h-(19+15*n))/2+14
    t(x+w/2,top,title,13.5,"middle","#111","bold")
    for i,l in enumerate(lines): t(x+w/2,top+19+15*i,l,11,"middle")
def arrow(x1,y1,x2,y2):
    o.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="#333" stroke-width="1.6" marker-end="url(#a)"/>')
R="#c22"; U=("#a55","#fff4f2"); P=("#468","#f3f7fc"); G=("#2a7a2a","#fff")
o.append(f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" font-family="Helvetica, Arial, sans-serif">')
o.append('<defs><marker id="a" markerWidth="10" markerHeight="8" refX="9" refY="4" orient="auto"><path d="M0,0 L10,4 L0,8 z" fill="#333"/></marker></defs>')
o.append(f'<rect width="{W}" height="{H}" fill="#fff"/>')
Y,h=60,84
box(15,Y,150,h,"TX gateway",["edge of the OT network:","reads SCADA, hashes,","signs each record"],*U)
box(215,Y,180,h,"One-way channel",["loss, corruption, duplicates,","reordering, forged frames"],*U)
box(455,Y,240,h,"Receiver (PA1)",["checks hash and signature","(public keys installed offline),","replay window (W = 64), store"],*P)
box(745,Y,200,h,"Database",["verified records","+ decision log","(incl. rejected frames)"],*P)
cy=Y+h/2
arrow(165,cy,213,cy); t(189,cy-8,"frames",10.5,"middle")
arrow(395,cy,453,cy)
arrow(695,cy,743,cy); t(719,cy-8,"record",10.5,"middle")
o.append(f'<line x1="425" y1="22" x2="425" y2="190" stroke="{R}" stroke-width="2.5" stroke-dasharray="9 5"/>')
t(431,36,"TB1",13,"start",R,"bold"); t(431,170,"raw frame bytes",10.5,"start",R)
o.append('<rect x="15" y="176" width="150" height="56" rx="8" fill="#fffdf2" stroke="#9a7b00" stroke-width="1.3" stroke-dasharray="4,3"/>')
t(90,196,"SCADA / historian",12.5,"middle","#111","bold"); t(90,212,"(plant context,",10.5,"middle"); t(90,225,"simulated in the demo)",10.5,"middle")
arrow(90,176,90,Y+h+2); t(98,163,"read",10.5)
# C7
o.append('<rect x="300" y="232" width="645" height="165" rx="10" fill="#eef7ee" stroke="#2a7a2a" stroke-width="2"/>')
t(315,255,"C7 Data Quality Analysis (this module)",14,"start","#1d5e1d","bold")
BY,BH=272,108
box(315,BY,170,BH,"3. Report",["GET /gaps, /quality,","CLI; checks the query,","limits the output"],*G)
box(525,BY,195,BH,"2. Analyze",["gaps: PENDING / LOST,","freshness, values (range,","step, stuck, sensor flag),","verdict per source"],*G)
box(760,BY,170,BH,"1. Read",["read-only snapshot:","ids, receive time,","values, rejection","counts"],*G)
arrow(845,Y+h,845,BY-2); t(853,205,"records (read only)",10.5)
arrow(760,BY+BH/2,722,BY+BH/2); arrow(525,BY+BH/2,487,BY+BH/2)
# operator + TB2
box(15,BY,185,BH,"Operator",["decides which data","to recover by","other means"],*U)
o.append(f'<line x1="284" y1="226" x2="284" y2="405" stroke="{R}" stroke-width="2.5" stroke-dasharray="9 5"/>')
t(284,218,"TB2",13,"middle",R,"bold")
arrow(315,300,202,300); t(206,292,"JSON report",10.5)
arrow(202,352,313,352); t(206,368,"query",10.5)
ly=428
o.append(f'<rect x="15" y="{ly-11}" width="14" height="12" fill="#fff4f2" stroke="#a55"/>'); t(35,ly,"untrusted side",11)
o.append(f'<rect x="125" y="{ly-11}" width="14" height="12" fill="#fffdf2" stroke="#9a7b00" stroke-dasharray="3,2"/>'); t(145,ly,"plant context",11)
o.append(f'<rect x="230" y="{ly-11}" width="14" height="12" fill="#f3f7fc" stroke="#468"/>'); t(250,ly,"receiver host (PA1)",11)
o.append(f'<rect x="370" y="{ly-11}" width="14" height="12" fill="#eef7ee" stroke="#2a7a2a"/>'); t(390,ly,"new module (PA2)",11)
o.append(f'<line x1="505" y1="{ly-4}" x2="535" y2="{ly-4}" stroke="{R}" stroke-width="2.5" stroke-dasharray="9 5"/>'); t(541,ly,"trust boundary: everything that crosses it is checked",11)
o.append('</svg>')
open(__import__('os').path.join(__import__('os').path.dirname(__file__),'..','fig_schematic.svg'),'w').write('\n'.join(o))
