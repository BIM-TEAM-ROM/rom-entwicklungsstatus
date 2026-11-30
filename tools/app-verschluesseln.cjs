// Legt eine App HTML verschlüsselt im Repo ab (nur mit dem öffentlichen Schlüssel, kein Passwort nötig).
// Aufruf im Repo Ordner: node tools/app-verschluesseln.cjs <app.html> <bereich> <name>
// Beispiel: node tools/app-verschluesseln.cjs ROM_IFC_Analyzer.html ifc-analyzer ifc-analyzer
const fs=require("fs"),path=require("path");const RC=require("../crypto.js");
const [src,ber,name]=process.argv.slice(2);const ok=/^[a-z0-9][a-z0-9\-]{1,40}$/;
if(!src||!ok.test(ber||"")||!ok.test(name||"")){console.error("Aufruf: node tools/app-verschluesseln.cjs <app.html> <bereich> <name>  (bereich und name: klein, Ziffern, Bindestrich)");process.exit(1)}
(async()=>{const root=path.join(__dirname,"..");const keys=JSON.parse(fs.readFileSync(path.join(root,"keys.json"),"utf8"));
const html=fs.readFileSync(src,"utf8");const rel=`apps/${ber}/${name}.enc.json`;fs.mkdirSync(path.join(root,"apps",ber),{recursive:true});
const box=await RC.encrypt(keys,{t:new Date().toISOString(),name,html});fs.writeFileSync(path.join(root,rel),JSON.stringify(box));
const mb=fs.statSync(path.join(root,rel)).size/1048576;if(mb>90){console.error("Zu groß für GitHub ("+mb.toFixed(1)+" MB)");process.exit(2)}
console.log("Abgelegt: "+rel+" ("+mb.toFixed(1)+" MB)\nLink für die Karte: https://bim-team-rom.github.io/rom-entwicklungsstatus/#app="+rel)})();
