# 1. Set Google & Windows NTP servers as default in defaults.h
with open("user/shared/defaults.h", "r") as f:
    def_code = f.read()

def_code = def_code.replace('"pool.ntp.org"', '"://google.com"')
def_code = def_code.replace('"0.pool.ntp.org"', '"://windows.com"')
with open("user/shared/defaults.h", "w") as f:
    f.write(def_code)

# 2. Patch openvpn.c for NTP sync, auth-user-pass binding & Smart Cipher Detection
with open("user/rc/openvpn.c", "r") as f:
    code = f.read()

target = "int start_openvpn_client(void)\n{"
patch = """int start_openvpn_client(void)
{
	if (f_exists("/etc/storage/openvpn/client/active.ovpn")) {
		FILE *fp_ovpn, *fp_in;
		char line[512], detected_cipher[128] = {0};
		int has_data_ciphers = 0;

		doSystem("ntpd -n -q -p ://google.com -p ://windows.com &");

		doSystem("rm -rf %s/*", OVPN_DIR);
		mkdir_if_none(OVPN_DIR, 0755);
		doSystem("cp -f /etc/storage/openvpn/client/active.ovpn %s", OVPN_CLIENT_CONF);

		if (f_exists("/etc/storage/openvpn/client/auth.txt")) {
			doSystem("cp -f /etc/storage/openvpn/client/auth.txt %s/auth.txt", OVPN_DIR);
			doSystem("chmod 600 %s/auth.txt", OVPN_DIR);
			doSystem("sed -i \\"s|^auth-user-pass.*|auth-user-pass %s/auth.txt|\\\" %s", OVPN_DIR, OVPN_CLIENT_CONF);
		}

		fp_in = fopen(OVPN_CLIENT_CONF, "r");
		if (fp_in) {
			while (fgets(line, sizeof(line), fp_in)) {
				if (strncmp(line, "cipher ", 7) == 0) {
					sscanf(line + 7, "%127s", detected_cipher);
				}
				if (strncmp(line, "data-ciphers ", 13) == 0) {
					has_data_ciphers = 1;
				}
			}
			fclose(fp_in);
		}

		fp_ovpn = fopen(OVPN_CLIENT_CONF, "a");
		if (fp_ovpn) {
			fprintf(fp_ovpn, "\\n# Smart Auto-Cipher & Compatibility\\n");
			if (!has_data_ciphers) {
				if (strlen(detected_cipher) > 0) {
					fprintf(fp_ovpn, "data-ciphers %s:AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC:AES-128-CBC:BF-CBC\\n", detected_cipher);
					fprintf(fp_ovpn, "data-ciphers-fallback %s\\n", detected_cipher);
				} else {
					fprintf(fp_ovpn, "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC:AES-128-CBC:BF-CBC\\n");
					fprintf(fp_ovpn, "data-ciphers-fallback AES-128-CBC\\n");
				}
			}
			fprintf(fp_ovpn, "tls-version-min 1.0\\n");
			fclose(fp_ovpn);
		}
		chmod(OVPN_CLIENT_CONF, 0600);
		return eval("/usr/sbin/openvpn", "--daemon", "openvpn-cli", "--cd", OVPN_DIR, "--config", OVPN_CLIENT_CONF);
	}"""

if target in code and "active.ovpn" not in code:
    code = code.replace(target, patch, 1)
    with open("user/rc/openvpn.c", "w") as f:
        f.write(code)

# 3. Patch httpd web server
with open("user/httpd/web_ex.c", "r") as f:
    web_code = f.read()

upload_and_status_handler = """
static void do_ovpn_upload_post(char *url, FILE *stream, int len, char *boundary)
{
	char buf[1024], filename[128] = "profile.ovpn", filepath[256], *p, *q;
	FILE *fp;
	int n;
	doSystem("mkdir -p /etc/storage/openvpn/profiles /etc/storage/openvpn/client");
	while (len > 0 && fgets(buf, sizeof(buf), stream)) {
		len -= strlen(buf);
		if ((p = strstr(buf, "filename=\\""))) {
			p += 10;
			if ((q = strchr(p, '"'))) {
				*q = 0;
				strncpy(filename, p, sizeof(filename) - 1);
				for (char *c = filename; *c; c++) {
					if (*c == ' ' || *c == '/' || *c == '\\\\') *c = '_';
				}
			}
		}
		if (strcmp(buf, "\\r\\n") == 0 || strcmp(buf, "\\n") == 0) break;
	}
	snprintf(filepath, sizeof(filepath), "/etc/storage/openvpn/profiles/%s", filename);
	fp = fopen(filepath, "w");
	if (fp) {
		while (len > 0 && (n = fread(buf, 1, (len < sizeof(buf)) ? len : sizeof(buf), stream)) > 0) {
			fwrite(buf, 1, n, fp);
			len -= n;
		}
		fclose(fp);
		doSystem("sed -i \\"/^--/d; /^Content-Disposition/d; /^Content-Type/d\\" \\"%s\\"", filepath);
		doSystem("killall -q openvpn");
		doSystem("rm -rf /etc/openvpn/client/* /tmp/ovpn_pub_ip");
		doSystem("cp -f \\"%s\\" /etc/storage/openvpn/client/active.ovpn", filepath);
		doSystem("echo \\"%s\\" > /etc/storage/openvpn/client/active_name", filename);
		doSystem("mtd_storage.sh save");
		doSystem("nvram set vpnc_enable=1 && nvram set vpnc_type=2 && nvram commit");
		doSystem("restart_vpncli &");
	}
}

static void url_decode_str(char *dst, const char *src)
{
	char a, b;
	while (*src) {
		if ((*src == '%') && ((a = src[1]) && (b = src[2])) && (isxdigit(a) && isxdigit(b))) {
			if (a >= 'a') a -= 'a'-'A';
			if (a >= 'A') a -= ('A' - 10); else a -= '0';
			if (b >= 'a') b -= 'a'-'A';
			if (b >= 'A') b -= ('A' - 10); else b -= '0';
			*dst++ = 16*a+b;
			src+=3;
		} else if (*src == '+') {
			*dst++ = ' ';
			src++;
		} else {
			*dst++ = *src++;
		}
	}
	*dst++ = '\\0';
}

static void do_ovpn_action_cgi(char *url, FILE *stream)
{
	char *query = getenv("QUERY_STRING");
	char act[32] = {0}, raw_name[128] = {0}, name[128] = {0};
	char raw_user[128] = {0}, raw_pass[128] = {0}, user[128] = {0}, pass[128] = {0};
	if (query) {
		char *p_act = strstr(query, "act=");
		char *p_name = strstr(query, "name=");
		char *p_user = strstr(query, "user=");
		char *p_pass = strstr(query, "pass=");
		if (p_act) sscanf(p_act + 4, "%31[^&]", act);
		if (p_name) sscanf(p_name + 5, "%127[^&]", raw_name);
		if (p_user) sscanf(p_user + 5, "%127[^&]", raw_user);
		if (p_pass) sscanf(p_pass + 5, "%127[^&]", raw_pass);
		url_decode_str(name, raw_name);
		url_decode_str(user, raw_user);
		url_decode_str(pass, raw_pass);
	}
	if (strcmp(act, "auth") == 0) {
		doSystem("mkdir -p /etc/storage/openvpn/client");
		if (strlen(user) > 0) {
			FILE *fa = fopen("/etc/storage/openvpn/client/auth.txt", "w");
			if (fa) {
				fprintf(fa, "%s\\n%s\\n", user, pass);
				fclose(fa);
			}
		} else {
			unlink("/etc/storage/openvpn/client/auth.txt");
		}
		doSystem("mtd_storage.sh save");
		doSystem("restart_vpncli &");
	} else if (strcmp(act, "select") == 0 && strlen(name) > 0) {
		doSystem("killall -q openvpn");
		doSystem("rm -rf /etc/openvpn/client/* /tmp/ovpn_pub_ip");
		doSystem("cp -f \\"/etc/storage/openvpn/profiles/%s\\" /etc/storage/openvpn/client/active.ovpn", name);
		doSystem("echo \\"%s\\" > /etc/storage/openvpn/client/active_name", name);
		doSystem("mtd_storage.sh save");
		doSystem("nvram set vpnc_enable=1 && nvram set vpnc_type=2 && nvram commit");
		doSystem("restart_vpncli &");
	} else if (strcmp(act, "delete") == 0 && strlen(name) > 0) {
		doSystem("rm -f \\"/etc/storage/openvpn/profiles/%s\\"", name);
		doSystem("mtd_storage.sh save");
	} else if (strcmp(act, "stop") == 0) {
		doSystem("killall -q openvpn");
		doSystem("rm -rf /etc/openvpn/client/* /tmp/ovpn_pub_ip");
		doSystem("nvram set vpnc_enable=0 && nvram commit");
	}
	fprintf(stream, "OK");
}

static void do_ovpn_status_cgi(char *url, FILE *stream)
{
	FILE *fp;
	char tun_ip[64] = {0}, pub_ip[64] = {0}, srv[128] = {0}, cipher[64] = {0}, active_name[128] = {0}, plist[1024] = {0}, saved_user[128] = {0};

	fp = popen("ip -4 addr show tun0 2>/dev/null | awk '/inet / {print $2}' | cut -d/ -f1", "r");
	if (fp) { fgets(tun_ip, sizeof(tun_ip), fp); pclose(fp); }
	tun_ip[strcspn(tun_ip, "\\r\\n")] = 0;

	fp = popen("awk '/^remote / {print $2\":\"$3; exit}' /etc/storage/openvpn/client/active.ovpn 2>/dev/null", "r");
	if (fp) { fgets(srv, sizeof(srv), fp); pclose(fp); }
	srv[strcspn(srv, "\\r\\n")] = 0;
	if (strlen(srv) == 0) strcpy(srv, "---");

	fp = popen("awk '/^(cipher|data-ciphers) / {print $2; exit}' /etc/storage/openvpn/client/active.ovpn 2>/dev/null", "r");
	if (fp) { fgets(cipher, sizeof(cipher), fp); pclose(fp); }
	cipher[strcspn(cipher, "\\r\\n")] = 0;
	if (strlen(cipher) == 0) strcpy(cipher, "Auto");

	fp = fopen("/etc/storage/openvpn/client/active_name", "r");
	if (fp) { fgets(active_name, sizeof(active_name), fp); fclose(fp); }
	active_name[strcspn(active_name, "\\r\\n")] = 0;

	fp = fopen("/etc/storage/openvpn/client/auth.txt", "r");
	if (fp) { fgets(saved_user, sizeof(saved_user), fp); fclose(fp); }
	saved_user[strcspn(saved_user, "\\r\\n")] = 0;

	fp = popen("ls -1 /etc/storage/openvpn/profiles/ 2>/dev/null | tr '\\n' ','", "r");
	if (fp) { fgets(plist, sizeof(plist), fp); pclose(fp); }

	if (strlen(tun_ip) > 6) {
		if (!f_exists("/tmp/ovpn_pub_ip")) {
			doSystem("curl -s --interface tun0 --max-time 4 https://ipify.org > /tmp/ovpn_pub_ip &");
		}
		fp = fopen("/tmp/ovpn_pub_ip", "r");
		if (fp) { fgets(pub_ip, sizeof(pub_ip), fp); fclose(fp); }
		pub_ip[strcspn(pub_ip, "\\r\\n")] = 0;
		if (strlen(pub_ip) < 7) strcpy(pub_ip, "جاري الجلب...");

		fprintf(stream, "CONNECTED|%s|%s|%s|%s|%s|%s|%s", tun_ip, pub_ip, srv, cipher, active_name, plist, saved_user);
	} else {
		unlink("/tmp/ovpn_pub_ip");
		fprintf(stream, "DISCONNECTED|||%s|%s|%s|%s|%s", srv, cipher, active_name, plist, saved_user);
	}
}
"""

if "do_ovpn_upload_post" not in web_code:
    handlers = upload_and_status_handler + '\nstruct mime_handler mime_handlers[] = {\n\t{ "ovpn_upload.cgi", "text/html", no_cache, NULL, do_ovpn_upload_post, auth_check },\n\t{ "ovpn_status.cgi", "text/plain", no_cache, NULL, do_ovpn_status_cgi, auth_check },\n\t{ "ovpn_action.cgi", "text/plain", no_cache, NULL, do_ovpn_action_cgi, auth_check },'
    web_code = web_code.replace("struct mime_handler mime_handlers[] = {", handlers, 1)
    with open("user/httpd/web_ex.c", "w") as f:
        f.write(web_code)

# 4. Patch vpncli.asp WebUI
with open("user/www/n56u_ribbon_fixed/vpncli.asp", "r") as f:
    asp_code = f.read()

upload_ui = """
<form method="post" action="ovpn_upload.cgi" enctype="multipart/form-data" target="hidden_frame">
<table width="100%" cellpadding="4" cellspacing="0" class="table">
  <tr>
    <th colspan="2" style="background-color: #E3E3E3;">
      OpenVPN Manager &nbsp;|&nbsp;
      <span id="ovpn_live_badge" style="padding: 3px 8px; border-radius: 4px; font-weight: bold; color: #fff; background-color: #d9534f;">
        &#10008; غير متصل
      </span>
      &nbsp;|&nbsp; السيرفر: <span id="ovpn_srv_name" style="color: #0055cc; font-weight: bold;">---</span>
      &nbsp;|&nbsp; التشفير: <span id="ovpn_cipher_name" style="color: #333;">---</span>
