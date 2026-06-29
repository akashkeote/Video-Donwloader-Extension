const fs = require('fs');
let c = fs.readFileSync('9.2.71.2_0/content/panel.js', 'utf8');
const searchString = `            : (M(this.button_report),
              (this.p_description.textContent = C(
                "download_failed_description",
                [],
                i,
              )),
              this.button_report.invalidateState(() =>`;

const replaceString = `            : (M(this.button_report),
              console.error("[Flynamic DRM DEBUG] ERROR DETAILS: ", o),
              (this.p_description.textContent = (o.details ? o.details : (o.interrupt_reason || "Unknown Error")) + " | " + C(
                "download_failed_description",
                [],
                i,
              )),
              this.button_report.invalidateState(() =>`;

c = c.replace(searchString, replaceString);
fs.writeFileSync('9.2.71.2_0/content/panel.js', c);
console.log('Patched panel.js');
