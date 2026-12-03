import glob

with open("user/shared/defaults.h", "r") as f:
    d = f.read().replace('"pool.ntp.org"', '"://google.com"').replace('"0.pool.ntp.org"', '"://windows.com"')
with open("user/shared/defaults.h", "w") as f:
    f.write(d)

ovpn_rc_file = None
for fn in glob.glob("user/rc/*.c"):
    with open(fn, "r", errors="ignore") as f:
        if "start_openvpn_client" in f.read():
            ovpn_rc_file = fn
            break

with open(ovpn_rc_file, "r") as f:
    c = f.read()

t = "int start_openvpn_client(void)\n{"
p = """int start_openvpn_client(void)
{
    if (f_exists("/etc/storage/openvpn/client/active.ovpn")) {
        FILE *fo, *fi;
        char ln[512], cph[128] = {0};
        int has_dc = 0;
        doSystem("ntpd -n -q -p ://google.com -p ://windows.com &");
        doSystem("rm -rf %s/*", OVPN_DIR);
        mkdir_if_none(OVPN_DIR, 0755);
        doSystem("cp -f /etc/storage/openvpn/client/active.ovpn %s", OVPN_CLIENT_CONF);
        if (f_exists("/etc/storage/openvpn/client/auth.txt")) {
            doSystem("cp -f /etc/storage/openvpn/client/auth.txt %s/auth.txt && chmod 600 %s/auth.txt", OVPN_DIR, OVPN_DIR);
            doSystem("sed -i \\"s|^auth-user-pass.*|auth-user-pass %s/auth.txt|\\\" %s", OVPN_DIR, OVPN_CLIENT_CONF);
        }
        fi = fopen(OVPN_CLIENT_CONF, "r");
        if (fi) {
            while (fgets(ln, sizeof(ln), fi)) {
                if (strncmp(ln, "cipher ", 7) == 0) sscanf(ln + 7, "%127s", cph);
                if (strncmp(ln, "data-ciphers ", 13) == 0) has_dc = 1;
            }
            fclose(fi);
        }
        fo = fopen(OVPN_CLIENT_CONF, "a");
        if (fo) {
            if (!has_dc) {
                if (strlen(cph) > 0) fprintf(fo, "\\ndata-ciphers %s:AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC:AES-128-CBC:BF-CBC\\ndata-ciphers-fallback %s\\n", cph, cph);
                else fprintf(fo, "\\ndata-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC:AES-128-CBC:BF-CBC\\ndata-ciphers-fallback AES-128-CBC\\n");
            }
            fprintf(fo, "tls-version-min 1.0\\n");
            fclose(fo);
        }
        chmod(OVPN_CLIENT_CONF, 0600);
        return eval("/usr/sbin/openvpn", "--daemon", "openvpn-cli", "--cd", OVPN_DIR, "--config", OVPN_CLIENT_CONF);
    }"""

if t in c and "active.ovpn" not in c:
    with open(ovpn_rc_file, "w") as f:
        f.write(c.replace(t, p, 1))
print("PATCH1_OK")
with open("user/httpd/web_ex.c", "r") as f:
    w = f.read()

wh = """
static void do_ovpn_upload_post(char *url, FILE *stream, int len, char *boundary) {
    char buf[1024], fn[128] = "profile.ovpn", fpth[256], *p, *q;
    FILE *fp; int n;
    doSystem("mkdir -p /etc/storage/openvpn/profiles /etc/storage/openvpn/client");
    while (len > 0 && fgets(buf, sizeof(buf), stream)) {
        len -= strlen(buf);
        if ((p = strstr(buf, "filename=\\""))) {
            p += 10;
            if ((q = strchr(p, '"'))) {
                *q = 0; strncpy(fn, p, sizeof(fn) - 1);
                for (char *c = fn; *c; c++) if (*c == ' ' || *c == '/' || *c == '\\\\') *c = '_';
            }
        }
        if (strcmp(buf, "\\r\\n") == 0 || strcmp(buf, "\\n") == 0) break;
    }
    snprintf(fpth, sizeof(fpth), "/etc/storage/openvpn/profiles/%s", fn);
    if ((fp = fopen(fpth, "w"))) {
        while (len > 0 && (n = fread(buf, 1, (len < sizeof(buf)) ? len : sizeof(buf), stream)) > 0) { fwrite(buf, 1, n, fp); len -= n; }
        fclose(fp);
        doSystem("sed -i \\"/^--/d; /^Content-Disposition/d; /^Content-Type/d\\" \\"%s\\"", fpth);
        doSystem("killall -q openvpn; rm -rf /etc/openvpn/client/* /tmp/ovpn_pub_ip");
        doSystem("cp -f \\"%s\\" /etc/storage/openvpn/client/active.ovpn && echo \\"%s\\" > /etc/storage/openvpn/client/active_name", fpth, fn);
        doSystem("mtd_storage.sh save && nvram set vpnc_enable=1 && nvram set vpnc_type=2 && nvram commit && restart_vpncli &");
    }
}
static void udec(char *d, const char *s) {
    char a, b;
    while (*s) {
        if ((*s == '%') && ((a = s[1]) && (b = s[2])) && (isxdigit(a) && isxdigit(b))) {
            a = (a >= 'a') ? a - 87 : ((a >= 'A') ? a - 55 : a - 48);
            b = (b >= 'a') ? b - 87 : ((b >= 'A') ? b - 55 : b - 48);
            *d++ = 16 * a + b; s += 3;
        } else if (*s == '+') { *d++ = ' '; s++; } else { *d++ = *s++; }
    }
    *d = 0;
}
static void do_ovpn_action_cgi(char *url, FILE *stream) {
    char *q = getenv("QUERY_STRING"), act[32] = {0}, rn[128] = {0}, nm[128] = {0}, ru[128] = {0}, rp[128] = {0}, u[128] = {0}, pw[128] = {0};
    if (q) {
        char *pa = strstr(q, "act="), *pn = strstr(q, "name="), *pu = strstr(q, "user="), *pp = strstr(q, "pass=");
        if (pa) sscanf(pa + 4, "%31[^&]", act);
        if (pn) { sscanf(pn + 5, "%127[^&]", rn); udec(nm, rn); }
        if (pu) { sscanf(pu + 5, "%127[^&]", ru); udec(u, ru); }
        if (pp) { sscanf(pp + 5, "%127[^&]", rp); udec(pw, rp); }
    }
    if (!strcmp(act, "auth")) {
        doSystem("mkdir -p /etc/storage/openvpn/client");
        if (strlen(u) > 0) { FILE *fa = fopen("/etc/storage/openvpn/client/auth.txt", "w"); if (fa) { fprintf(fa, "%s\\n%s\\n", u, pw); fclose(fa); } }
        else unlink("/etc/storage/openvpn/client/auth.txt");
        doSystem("mtd_storage.sh save && restart_vpncli &");
    } else if (!strcmp(act, "select") && strlen(nm) > 0) {
        doSystem("killall -q openvpn; rm -rf /etc/openvpn/client/* /tmp/ovpn_pub_ip");
        doSystem("cp -f \\"/etc/storage/openvpn/profiles/%s\\" /etc/storage/openvpn/client/active.ovpn && echo \\"%s\\" > /etc/storage/openvpn/client/active_name", nm, nm);
        doSystem("mtd_storage.sh save && nvram set vpnc_enable=1 && nvram set vpnc_type=2 && nvram commit && restart_vpncli &");
    } else if (!strcmp(act, "delete") && strlen(nm) > 0) {
        doSystem("rm -f \\"/etc/storage/openvpn/profiles/%s\\" && mtd_storage.sh save", nm);
    } else if (!strcmp(act, "stop")) {
        doSystem("killall -q openvpn; rm -rf /etc/openvpn/client/* /tmp/ovpn_pub_ip; nvram set vpnc_enable=0 && nvram commit");
    }
    fprintf(stream, "OK");
}
static void do_ovpn_status_cgi(char *url, FILE *stream) {
    FILE *fp; char tip[64] = {0}, pip[64] = {0}, srv[128] = {0}, cph[64] = {0}, an[128] = {0}, pl[1024] = {0}, su[128] = {0};
    if ((fp = popen("ip -4 addr show tun0 2>/dev/null | awk '/inet / {print $2}' | cut -d/ -f1", "r"))) { fgets(tip, sizeof(tip), fp); pclose(fp); }
    if ((fp = popen("awk '/^remote / {print $2\":\"$3; exit}' /etc/storage/openvpn/client/active.ovpn 2>/dev/null", "r"))) { fgets(srv, sizeof(srv), fp); pclose(fp); }
    if ((fp = popen("awk '/^(cipher|data-ciphers) / {print $2; exit}' /etc/storage/openvpn/client/active.ovpn 2>/dev/null", "r"))) { fgets(cph, sizeof(cph), fp); pclose(fp); }
    if ((fp = fopen("/etc/storage/openvpn/client/active_name", "r"))) { fgets(an, sizeof(an), fp); fclose(fp); }
    if ((fp = fopen("/etc/storage/openvpn/client/auth.txt", "r"))) { fgets(su, sizeof(su), fp); fclose(fp); }
    if ((fp = popen("ls -1 /etc/storage/openvpn/profiles/ 2>/dev/null | tr '\\n' ','", "r"))) { fgets(pl, sizeof(pl), fp); pclose(fp); }
    tip[strcspn(tip, "\\r\\n")] = 0; srv[strcspn(srv, "\\r\\n")] = 0; cph[strcspn(cph, "\\r\\n")] = 0; an[strcspn(an, "\\r\\n")] = 0; su[strcspn(su, "\\r\\n")] = 0;
    if (!strlen(srv)) strcpy(srv, "---");
    if (!strlen(cph)) strcpy(cph, "Auto");
    if (strlen(tip) > 6) {
        if (!f_exists("/tmp/ovpn_pub_ip")) doSystem("curl -s --interface tun0 --max-time 4 https://ipify.org > /tmp/ovpn_pub_ip &");
        if ((fp = fopen("/tmp/ovpn_pub_ip", "r"))) { fgets(pip, sizeof(pip), fp); fclose(fp); }
        pip[strcspn(pip, "\\r\\n")] = 0;
        if (strlen(pip) < 7) strcpy(pip, "جاري الجلب...");
        fprintf(stream, "CONNECTED|%s|%s|%s|%s|%s|%s|%s", tip, pip, srv, cph, an, pl, su);
    } else {
        unlink("/tmp/ovpn_pub_ip");
        fprintf(stream, "DISCONNECTED|||%s|%s|%s|%s|%s", srv, cph, an, pl, su);
    }
}
"""

if "do_ovpn_upload_post" not in w:
    h = wh + '\nstruct mime_handler mime_handlers[] = {\n    { "ovpn_upload.cgi", "text/html", no_cache, NULL, do_ovpn_upload_post, auth_check },\n    { "ovpn_status.cgi", "text/plain", no_cache, NULL, do_ovpn_status_cgi, auth_check },\n    { "ovpn_action.cgi", "text/plain", no_cache, NULL, do_ovpn_action_cgi, auth_check },'
    with open("user/httpd/web_ex.c", "w") as f:
        f.write(w.replace("struct mime_handler mime_handlers[] = {", h, 1))

with open("user/www/n56u_ribbon_fixed/vpncli.asp", "r") as f:
    a = f.read()

ui = """
<form method="post" action="ovpn_upload.cgi" enctype="multipart/form-data" target="hidden_frame">
<table width="100%" cellpadding="4" cellspacing="0" class="table">
  <tr><th colspan="2" style="background-color:#E3E3E3;">OpenVPN Manager | <span id="ovpn_badge" style="padding:3px 8px;border-radius:4px;font-weight:bold;color:#fff;background:#d9534f;">&#10008; غير متصل</span> | السيرفر: <span id="ovpn_srv" style="color:#0055cc;">---</span> | التشفير: <span id="ovpn_cph">---</span></th></tr>
  <tr id="ovpn_ipr" style="display:none;background:#f9fff9;"><th width="40%">عناوين IP الممنوحة:</th><td><b>IP النفق:</b> <span id="ovpn_tip" style="color:#2b542c;font-weight:bold;">---</span> | <b>IP الخارجي:</b> <span id="ovpn_pip" style="color:#0055cc;font-weight:bold;">---</span></td></tr>
  <tr><th>بيانات الدخول (ProtonVPN):</th><td><input type="text" id="ovpn_u" placeholder="Username" style="width:110px;margin:0;" /> <input type="password" id="ovpn_p" placeholder="Password" style="width:110px;margin:0;" /> <input type="button" class="btn btn-info" value="حفظ" onclick="ovpnAuth();" /></td></tr>
  <tr><th>الملفات المحفوظة:</th><td><select id="ovpn_pl" style="width:180px;margin:0;"></select> <input type="button" class="btn btn-success" value="اتصال" onclick="ovpnAct('select');" /> <input type="button" class="btn btn-warning" value="إيقاف" onclick="ovpnAct('stop');" /> <input type="button" class="btn btn-danger" value="حذف" onclick="ovpnAct('delete');" /></td></tr>
  <tr><th>رفع ملف جديد (.ovpn):</th><td><input type="file" name="ovpn_file" accept=".ovpn,.conf" style="width:190px;" /> <input type="submit" class="btn btn-primary" value="رفع واتصال" onclick="document.getElementById('ovpn_badge').innerHTML='جاري الاتصال...';document.getElementById('ovpn_badge').style.background='#f0ad4e';" /></td></tr>
</table>
</form>
<script>
var lps="",al=false;
function ovpnAuth(){var x=new XMLHttpRequest();x.open("GET","ovpn_action.cgi?act=auth&user="+encodeURIComponent(document.getElementById("ovpn_u").value)+"&pass="+encodeURIComponent(document.getElementById("ovpn_p").value)+"&_="+Date.now(),true);x.onreadystatechange=function(){if(x.readyState==4){alert("تم الحفظ!");ovpnStat();}};x.send();}
function ovpnAct(a){var n=document.getElementById("ovpn_pl").value||"";if((a=="select"||a=="delete")&&!n)return alert("اختر ملفاً");if(a=="delete"&&!confirm("حذف "+n+"؟"))return;var x=new XMLHttpRequest();x.open("GET","ovpn_action.cgi?act="+a+"&name="+encodeURIComponent(n)+"&_="+Date.now(),true);x.onreadystatechange=function(){if(x.readyState==4){lps="";ovpnStat();}};x.send();}
function ovpnStat(){var x=new XMLHttpRequest();x.open("GET","ovpn_status.cgi?_="+Date.now(),true);x.onreadystatechange=function(){if(x.readyState==4&&x.status==200){var r=x.responseText.split("|"),b=document.getElementById("ovpn_badge"),ir=document.getElementById("ovpn_ipr");document.getElementById("ovpn_srv").innerHTML=r[3]||"---";document.getElementById("ovpn_cph").innerHTML=r[4]||"Auto";if(!al&&r[7]){document.getElementById("ovpn_u").value=r[7];al=true;}if(r[6]!==lps){lps=r[6];var s=document.getElementById("ovpn_pl");s.innerHTML="";r[6].split(",").forEach(function(i){if(i){var o=document.createElement("option");o.value=o.text=i;if(i===r[5])o.selected=true;s.appendChild(o);}});}if(r[0]==="CONNECTED"){b.style.background="#5cb85c";b.innerHTML="&#10004; متصل ("+r[5]+")";ir.style.display="";document.getElementById("ovpn_tip").innerHTML=r[1];document.getElementById("ovpn_pip").innerHTML=r[2];}else{b.style.background="#d9534f";b.innerHTML="&#10008; غير متصل";ir.style.display="none";}}};x.send();}
setInterval(ovpnStat,3000);window.addEventListener("load",ovpnStat);
</script>
"""

if "ovpn_upload.cgi" not in a:
    with open("user/www/n56u_ribbon_fixed/vpncli.asp", "w") as f:
