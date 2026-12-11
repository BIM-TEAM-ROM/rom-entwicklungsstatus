// Legt eine App HTML oder Unterlage (PDF, MD, Bild, Excel …) verschlüsselt im Repo ab.
// Nur mit dem öffentlichen Schlüssel, kein Passwort nötig.
// Aufruf im Repo Ordner: node tools/app-verschluesseln.cjs <datei> <bereich> <name>
// Beispiel: node tools/app-verschluesseln.cjs ROM_IFC_Analyzer.html ifc-analyzer ifc-analyzer
const fs=require("fs"),path=require("path");const RC=require("../crypto.js");
const [src,ber,name]=process.argv.slice(2);const ok=/^[a-z0-9][a-z0-9\-]{1,60}$/;
if(!src||!ok.test(ber||"")||!ok.test(name||"")){console.error("Aufruf: node tools/app-verschluesseln.cjs <datei> <bereich> <name>  (bereich und name: klein, Ziffern, Bindestrich)");process.exit(1)}
const MIME={".html":"text/html",".htm":"text/html",".pdf":"application/pdf",".md":"text/markdown",".txt":"text/plain",".png":"image/png",".jpg":"image/jpeg",".jpeg":"image/jpeg",".xlsx":"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",".docx":"application/vnd.openxmlformats-officedocument.wordprocessingml.document",".pptx":"application/vnd.openxmlformats-officedocument.presentationml.presentation",".zip":"application/zip"};
(async()=>{const root=path.join(__dirname,"..");const keys=JSON.parse(fs.readFileSync(path.join(root,"keys.json"),"utf8"));
const ext=path.extname(src).toLowerCase(),mime=MIME[ext]||"application/octet-stream",buf=fs.readFileSync(src);
const obj={t:new Date().toISOString(),name,file:path.basename(src),mime};if(mime==="text/html")obj.html=buf.toString("utf8");else obj.b64=buf.toString("base64");
const rel=`apps/${ber}/${name}.enc.json`;fs.mkdirSync(path.join(root,"apps",ber),{recursive:true});
fs.writeFileSync(path.join(root,rel),JSON.stringify(await RC.encrypt(keys,obj)));
const mb=fs.statSync(path.join(root,rel)).size/1048576;if(mb>90){fs.unlinkSync(path.join(root,rel));console.error("Zu groß für GitHub ("+mb.toFixed(1)+" MB)");process.exit(2)}
console.log("Abgelegt: "+rel+" ("+mb.toFixed(1)+" MB)\nLink für die Karte: https://stefanmikerevic7.github.io/rom-entwicklungsstatus/#app="+rel)})();
