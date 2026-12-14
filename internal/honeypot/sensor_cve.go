package honeypot

import (
	"net/http"
	"sort"
	"strings"
)

// Etiketten fuer bekannte, haeufig angegriffene Luecken (H9 Punkt 6). Feste Liste im Programm, neue Eintraege kommen
// mit einem Update. Nur veroeffentlichte Erkennungsmerkmale (Methode, Pfad, Name einer Kopfzeile oder eines Felds),
// nur „enthaelt“-Vergleiche, keine Exploits. Ein Treffer heisst „sieht nach einem Versuch aus“, mehr nicht - die Falle
// fuehrt nichts aus. Zweck: Detail cve=<Nummer> und Art http:exploit (sensor_http.go).

// sensorCVERule: alle angegebenen Merkmale muessen zutreffen (klein geschrieben).
type sensorCVERule struct {
	id     string
	method string   // "" = jede
	path   []string // im dekodierten Pfad (ohne Abfrage)
	has    []string // irgendwo in der Anfrage: dekodiertes Ziel, Kopfzeilen als "name: wert", Body (roh und dekodiert)
	raw    []string // im Ziel, wie es geschickt wurde (fuer kodierte Merkmale)
}

func cvePath(id string, p ...string) sensorCVERule { return sensorCVERule{id: id, path: p} }
func cveHas(id string, h ...string) sensorCVERule  { return sensorCVERule{id: id, has: h} }
func cveRaw(id string, r ...string) sensorCVERule  { return sensorCVERule{id: id, raw: r} }
func cvePathHas(id, p string, h ...string) sensorCVERule {
	return sensorCVERule{id: id, path: []string{p}, has: h}
}

// sensorCVERules: der erste Treffer gilt, deshalb genauere Eintraege vor allgemeineren.
var sensorCVERules = []sensorCVERule{
	// 2026
	cveHas("CVE-2026-109618", "php_session_upload_progress"), // PHP2Shell (PHP-Kern)
	cveHas("CVE-2026-109618", "user-agent: php2shell"),
	cvePath("CVE-2026-21962", "/bea_wls_internal/proxyservlet"),                                     // Oracle WebLogic Proxy-Plug-in
	{id: "CVE-2026-9586", method: http.MethodPost, path: []string{"/pa"}, has: []string{"phoneip"}}, // Sangoma Switchvox
	// 2025
	cveHas("CVE-2025-55182", "next-action:", "resolved_model"), // React2Shell
	cveHas("CVE-2025-55182", "next-action:", "__proto__"),
	cveHas("CVE-2025-29927", "x-middleware-subrequest:"),             // Next.js
	cvePath("CVE-2025-53770", "/_layouts/15/toolpane.aspx"),          // SharePoint
	cvePath("CVE-2025-31324", "/developmentserver/metadatauploader"), // SAP NetWeaver
	cveHas("CVE-2025-64446", "fwbcgi"),                               // FortiWeb
	cvePath("CVE-2025-61882", "/oa_html/syncservlet"),                // Oracle E-Business Suite
	cvePath("CVE-2025-61882", "/oa_html/configurator/uiservlet"),
	cvePath("CVE-2025-59287", "/reportingwebservice/reportingwebservice.asmx"), // WSUS
	cvePath("CVE-2025-59287", "/clientwebservice/client.asmx"),
	cvePath("CVE-2025-54236", "/customer/address_file/upload"),                 // Adobe Commerce
	cvePath("CVE-2025-5777", "/p/u/doauthentication.do"),                       // Citrix NetScaler
	cvePath("CVE-2025-3248", "/api/v1/validate/code"),                          // Langflow
	cveHas("CVE-2025-32432", "assets/generate-transform"),                      // Craft CMS
	{id: "CVE-2025-24813", method: http.MethodPut, path: []string{".session"}}, // Tomcat
	cveHas("CVE-2025-31161", "credential=crushadmin/"),                         // CrushFTP
	cvePathHas("CVE-2025-47812", "/loginok.html", "%00"),                       // Wing FTP
	cveHas("CVE-2025-0108", "ztp_gate.php"),                                    // PAN-OS
	cvePathHas("CVE-2025-4428", "/mifs/rs/api/v2/", "format=${"),               // Ivanti EPMM
	cveHas("CVE-2025-0520", "/home/page/uploadimg"),                            // ShowDoc
	cveHas("CVE-2025-49132", "/locales/locale.json", "pearcmd"),                // Pterodactyl
	// 2024
	{id: "CVE-2024-4577", raw: []string{"%add"}, has: []string{"allow_url_include"}}, // PHP-CGI
	cvePathHas("CVE-2024-3400", "/ssl-vpn/hipreport.esp", "sessid=", "../"),          // PAN-OS GlobalProtect
	cveHas("CVE-2024-0012", "x-pan-authcheck: off"),                                  // PAN-OS
	cvePathHas("CVE-2024-24919", "/clients/mycrl", "acshell"),                        // Check Point
	cvePath("CVE-2024-1709", "/setupwizard.aspx"),                                    // ScreenConnect
	cveHas("CVE-2024-27198", "jsp=/app/rest/"),                                       // TeamCity
	cvePathHas("CVE-2024-36401", "/geoserver/", "java.lang.runtime"),                 // GeoServer
	cvePath("CVE-2024-3273", "/cgi-bin/nas_sharing.cgi"),                             // D-Link NAS
	cvePathHas("CVE-2024-10914", "/cgi-bin/account_mgr.cgi", "cgi_user_add"),         // D-Link NAS
	cvePathHas("CVE-2024-3721", "/device.rsp", "___s_o_s_t_r_e_a_max___"),            // TBK DVR
	cvePathHas("CVE-2023-27997", "/remote/hostcheck_validate", "enc="),               // FortiOS
	cvePath("CVE-2024-21762", "/remote/hostcheck_validate"),                          // FortiOS
	cveHas("CVE-2024-8963", "/client/index.php?.php/gsb/"),                           // Ivanti CSA
	cveHas("CVE-2024-29973", "simzysh"),                                              // Zyxel NAS
	cveHas("CVE-2024-23692", "{.exec|"),                                              // Rejetto HFS
	cvePathHas("CVE-2024-34102", "/estimate-shipping-methods", "sourcedata"),         // Adobe Commerce
	// 2023
	cveHas("CVE-2023-46805", "/api/v1/totp/user-backup-code/"), // Ivanti Connect Secure
	cveHas("CVE-2023-22515", "bootstrapstatusprovider"),        // Confluence
	cvePath("CVE-2023-22527", "/template/aui/text-inline.vm"),  // Confluence
	cveHas("CVE-2023-7028", "user[email][]"),                   // GitLab
	cvePath("CVE-2023-42793", "/tokens/rpc2"),                  // TeamCity
	cvePath("CVE-2023-38646", "/api/setup/validate"),           // Metabase
	cvePath("CVE-2023-34362", "/moveitisapi/moveitisapi.dll"),  // MOVEit
	cvePath("CVE-2023-34362", "/human2.aspx"),
	cveHas("CVE-2023-27350", "page/setupcompleted"), // PaperCut
	cveHas("CVE-2023-20198", "logon_hash="),         // Cisco IOS XE
	cveRaw("CVE-2023-20198", "%2577ebui_wsma"),
	cveHas("CVE-2023-1389", ";stok=/locale"),                                            // TP-Link Archer
	cvePath("CVE-2023-23752", "/api/index.php/v1/config/application"),                   // Joomla
	cvePath("CVE-2023-35078", "/mifs/aad/api/v2/"),                                      // Ivanti EPMM
	cveHas("CVE-2023-36845", "phprc="),                                                  // Juniper J-Web
	cvePath("CVE-2023-26360", "/cf_scripts/scripts/ajax/ckeditor/plugins/filemanager/"), // ColdFusion
	cvePath("CVE-2023-49103", "getphpinfo.php"),                                         // ownCloud
	cvePath("CVE-2023-26801", "/goform/set_limitclient_cfg"),                            // LB-Link
	cveHas("CVE-2023-28121", "x-wcpay-platform-checkout-user:"),                         // WooCommerce Payments
	cvePath("CVE-2023-32315", "/setup/setup-s/"),                                        // Openfire
	// 2022
	cveHas("CVE-2021-44228", "${jndi:"),                                           // Log4Shell (vor Confluence, beide beginnen mit ${)
	cvePath("CVE-2022-26134", "/${"),                                              // Confluence
	cvePath("CVE-2022-1388", "/mgmt/tm/util/bash"),                                // F5 BIG-IP
	cveHas("CVE-2022-22965", "class.module.classloader"),                          // Spring4Shell
	cveHas("CVE-2022-22963", "spring.cloud.function.routing-expression"),          // Spring Cloud Function
	cvePath("CVE-2022-22947", "/actuator/gateway/routes"),                         // Spring Cloud Gateway
	cvePath("CVE-2022-30525", "/ztp/cgi-bin/handler"),                             // Zyxel
	cvePath("CVE-2022-40684", "/api/v2/cmdb/system/admin"),                        // FortiOS
	cvePathHas("CVE-2022-41040", "/autodiscover/autodiscover.json", "powershell"), // Exchange (ProxyNotShell)
	cvePath("CVE-2022-47966", "/samlresponseservlet"),                             // ManageEngine
	cvePath("CVE-2022-22954", "/catalog-portal/ui/oauth/verify"),                  // VMware Workspace ONE
	cvePath("CVE-2022-27925", "/service/extension/backup/mboximport"),             // Zimbra
	cveHas("CVE-2022-47945", "pearcmd", "lang="),                                  // ThinkPHP
	cvePathHas("CVE-2022-44877", "/login/index.php", "login=$("),                  // Control Web Panel
	cvePath("CVE-2022-29464", "/fileupload/toolsany"),                             // WSO2
	// WordPress-Kern (2026), nach den anderen pearcmd-Eintraegen
	cveHas("CVE-2026-87902", "pearcmd", "87902"),
	cveHas("CVE-2026-87902", "pearcmd", "wp-"),
	// 2021
	cveRaw("CVE-2021-41773", "/.%2e/"),        // Apache httpd
	cveRaw("CVE-2021-20090", "/images/..%2f"), // Arcadyan-Router
	cveHas("CVE-2021-26855", "x-beresource"),  // Exchange (ProxyLogon)
	cveHas("CVE-2021-26855", "x-anonresource-backend"),
	cvePathHas("CVE-2021-34473", "/autodiscover/autodiscover.json", "/mapi/nspi"), // Exchange (ProxyShell)
	cvePath("CVE-2021-26084", "/pages/createpage-entervariables.action"),          // Confluence
	cvePath("CVE-2021-26084", "/pages/doenterpagevariables.action"),
	cvePath("CVE-2021-3129", "/_ignition/execute-solution"),             // Laravel Ignition
	cvePath("CVE-2021-36260", "/sdk/weblanguage"),                       // Hikvision
	cvePath("CVE-2021-21972", "/ui/vropspluginui/rest/services/"),       // vCenter
	cvePath("CVE-2021-21985", "/ui/h5-vsan/rest/proxy/service/"),        // vCenter
	cvePath("CVE-2021-22005", "/analytics/telemetry/ph/api/hyper/send"), // vCenter
	cvePath("CVE-2021-25646", "/druid/indexer/v1/sampler"),              // Apache Druid
	cvePathHas("CVE-2021-43798", "/public/plugins/", ".."),              // Grafana
	cvePathHas("CVE-2021-41277", "/api/geojson", "url=file:"),           // Metabase
	cvePath("CVE-2021-40539", "/restapi/logoncustomization"),            // ManageEngine
	// 2020
	cveHas("CVE-2020-5902", "/tmui/login.jsp/..;/"),              // F5 BIG-IP
	cveHas("CVE-2020-14882", "console.portal"),                   // WebLogic
	cveHas("CVE-2020-3452", "portal_inc.lua"),                    // Cisco ASA
	cvePath("CVE-2020-8515", "/cgi-bin/mainfunction.cgi"),        // DrayTek
	cvePath("CVE-2020-9054", "weblogin.cgi"),                     // Zyxel NAS
	cvePath("CVE-2020-25078", "/config/getuser"),                 // D-Link DCS
	cvePath("CVE-2020-8958", "/boaform/admin/formping"),          // GPON-Router
	cvePath("CVE-2020-10987", "/goform/setusbunload"),            // Tenda
	cveHas("CVE-2020-17496", "widget_tabbedcontainer_tab_panel"), // vBulletin
	cvePath("CVE-2020-25506", "/cgi-bin/system_mgr.cgi"),         // D-Link DNS-320
	cvePath("CVE-2020-7961", "/api/jsonws/invoke"),               // Liferay
	cveHas("CVE-2020-17519", "/jobmanager/logs/.."),              // Apache Flink
	// 2019 und aelter
	cveHas("CVE-2019-19781", "/vpn/../vpns/"),                // Citrix ADC
	cveHas("CVE-2019-11510", "/dana-na/../"),                 // Pulse Secure
	cvePath("CVE-2019-2725", "/_async/asyncresponseservice"), // WebLogic
	cveHas("CVE-2019-16759", "widgetconfig[code]"),           // vBulletin
	cvePath("CVE-2019-16759", "ajax/render/widget_php"),
	cvePath("CVE-2019-15107", "/password_change.cgi"),             // Webmin
	cveHas("CVE-2019-17558", "wt=velocity"),                       // Apache Solr
	cvePathHas("CVE-2019-12725", "/cgi-bin/kerbynet", "x509view"), // Zeroshell
	cvePath("CVE-2019-3396", "/rest/tinymce/1/macro/preview"),     // Confluence
	cveHas("CVE-2018-20062", "invokefunction"),                    // ThinkPHP
	cveHas("CVE-2018-13379", "fgt_lang?lang=/.."),                 // FortiOS
	cveHas("CVE-2018-7600", "element_parents="),                   // Drupal
	cveHas("CVE-2018-7600", "#post_render"),
	cvePath("CVE-2018-10561", "/gponform/diag_form"),               // GPON-Router
	cvePathHas("CVE-2018-9995", "/device.rsp", "cmd=list"),         // TBK DVR
	cveHas("CVE-2018-1000861", "descriptorbyname/", "checkscript"), // Jenkins
	cvePath("CVE-2017-9841", "eval-stdin.php"),                     // PHPUnit
	cveHas("CVE-2017-5638", "#_memberaccess"),                      // Apache Struts
	cveHas("CVE-2017-5638", "content-type: %{"),
	cvePath("CVE-2017-17215", "/ctrlt/deviceupgrade_1"),                                  // Huawei HG532
	cveHas("CVE-2017-7921", "auth=ywrtaw46mtek"),                                         // Hikvision
	cvePath("CVE-2017-18368", "/cgi-bin/viewlog.asp"),                                    // Zyxel/Billion
	cvePath("CVE-2017-10271", "/wls-wsat/"),                                              // WebLogic
	cvePath("CVE-2017-12149", "/invoker/readonly"),                                       // JBoss
	cveHas("CVE-2016-20016", "/shell?cd"),                                                // MVPower DVR
	cveHas("CVE-2016-6277", "/cgi-bin/;"),                                                // Netgear
	cvePathHas("CVE-2016-10372", "/ud/act", "newntpserver"),                              // Eir D1000 (TR-064)
	cvePathHas("CVE-2015-2051", "/hnap1", "soapaction:", "purenetworks.com/hnap1/", "`"), // D-Link HNAP
	cveHas("CVE-2014-6271", ": () {"),                                                    // Shellshock
	cvePath("CVE-2014-8361", "/picsdesc.xml"),                                            // Realtek SDK
	cvePath("CVE-2014-8361", "/wanipcn.xml"),
	cvePath("CVE-2014-2321", "web_shell_cmd.gch"),   // ZTE
	cveHas("CVE-2012-1823", "-d allow_url_include"), // PHP-CGI

	// H10: weitere haeufig angegriffene Luecken (hinten angehaengt: die Eintraege oben behalten Vorrang)
	// Router, Kameras, NAS (Botnetze)
	cvePathHas("CVE-2024-12847", "/setup.cgi", "todo=syscmd"),                    // Netgear DGN
	cvePathHas("CVE-2024-12856", "/apply.cgi", "adj_time_year"),                  // Four-Faith
	cvePathHas("CVE-2024-11120", "/datesetting.cgi", "szsrvipaddr"),              // GeoVision
	cvePathHas("CVE-2024-7029", "/cgi-bin/supervisor/factory.cgi", "action="),    // AVTECH
	cvePathHas("CVE-2025-1316", "/camera-cgi/admin/param.cgi", "ntp_servername"), // Edimax IC-7100
	cvePathHas("CVE-2023-52163", "/cgi-bin/cgi_main.cgi", "time_tzsetup"),        // DigiEver
	cvePathHas("CVE-2023-25717", "/forms/dologin", "$("),                         // Ruckus
	cvePathHas("CVE-2023-33538", "/userrpm/wlannetworkrpm", "ssid1="),            // TP-Link WR940N
	cvePathHas("CVE-2019-16920", "/apply_sec.cgi", "ping_ipaddr"),                // D-Link
	cvePathHas("CVE-2013-7471", "/soap.cgi", "service=wanipconn1"),               // D-Link UPnP
	cvePathHas("CVE-2026-0625", "/dnscfg.cgi", "dnsprimary"),                     // D-Link DSL
	cvePath("CVE-2021-35395", "/goform/formwsc"),                                 // Realtek Jungle SDK
	cvePath("CVE-2021-35395", "/boafrm/formwsc"),
	cveHas("CVE-2021-33044", "netkeyboard"),               // Dahua
	cvePath("CVE-2018-17153", "/cgi-bin/network_mgr.cgi"), // WD My Cloud
	cvePath("CVE-2019-7192", "/photo/p/api/album.php"),    // QNAP Photo Station
	cvePath("CVE-2019-1653", "/cgi-bin/config.exp"),       // Cisco RV320
	// Firewalls, VPN, Gateways
	cvePathHas("CVE-2024-55591", "/ws/cli/open", "local_access_token"),      // FortiOS
	cvePath("CVE-2025-25257", "/api/fabric/device/status"),                  // FortiWeb
	cvePathHas("CVE-2024-53704", "/cgi-bin/sslvpnclient", "swap="),          // SonicWall SSL-VPN
	cveHas("CVE-2022-1040", "accessaction"),                                 // Sophos Firewall
	cvePath("CVE-2023-3519", "/gwtest/formssso"),                            // Citrix ADC
	cvePath("CVE-2023-4966", "/oauth/idp/.well-known/openid-configuration"), // Citrix Bleed
	cvePath("CVE-2024-21893", "/dana-ws/saml20.ws"),                         // Ivanti Connect Secure
	cvePath("CVE-2023-38035", "/mics/services/micslogservice"),              // Ivanti Sentry
	cvePath("CVE-2024-29824", "/wsstatusevents/eventhandler.asmx"),          // Ivanti EPM
	cvePathHas("CVE-2024-7593", "/apps/zxtm/wizard.fcgi", "localusers"),     // Ivanti vTM
	cvePath("CVE-2026-1281", "/mifs/c/appstore/fob/"),                       // Ivanti EPMM
	cvePath("CVE-2026-1340", "/mifs/c/aftstore/fob/"),                       // Ivanti EPMM
	cvePath("CVE-2024-5910", "/os/startup/restore/restoreadmin.php"),        // Palo Alto Expedition
	cvePath("CVE-2024-9463", "/api/convertcsvtoparquet.php"),                // Palo Alto Expedition
	cveRaw("CVE-2018-0296", "+cscou+/../+cscoe+"),                           // Cisco ASA
	cvePath("CVE-2025-20281", "enablestrongswantunnel"),                     // Cisco ISE
	cvePathHas("CVE-2024-1212", "/access/set", "enableapi"),                 // Progress LoadMaster
	cveRaw("CVE-2024-41713", "/npm-pwg/..;/"),                               // Mitel MiCollab
	cvePath("CVE-2022-31814", "/pfblockerng/www/index.php"),                 // pfSense pfBlockerNG
	// Anwendungen, Verwaltung, Datei-Transfer
	cvePathHas("CVE-2024-38856", "/webtools/control/", "programexport"), // Apache OFBiz
	cvePath("CVE-2023-49070", "/webtools/control/xmlrpc"),               // Apache OFBiz
	cvePath("CVE-2024-51567", "/databases/upgrademysqlstatus"),          // CyberPanel
	cvePath("CVE-2024-51567", "/ftp/getresetstatus"),
	cvePathHas("CVE-2025-48703", "/index.php", "acc=changeperm", "t_total"),       // CentOS Web Panel
	cvePathHas("CVE-2024-4040", "/webinterface/", "<include>"),                    // CrushFTP
	cveHas("CVE-2024-50623", "vlsync:"),                                           // Cleo Harmony
	cvePathHas("CVE-2023-0669", "/goanywhere/lic/accept", "bundle="),              // GoAnywhere
	cvePath("CVE-2025-10035", "/goanywhere/lic/accept/"),                          // GoAnywhere
	cveHas("CVE-2024-28995", "internaldir=", "internalfile="),                     // SolarWinds Serv-U
	cvePath("CVE-2024-4885", "/nmapi/recurringreport"),                            // WhatsUp Gold
	cvePath("CVE-2023-24489", "/documentum/upload.aspx"),                          // Citrix ShareFile
	cvePath("CVE-2024-4358", "/startup/register"),                                 // Telerik Report Server
	cvePathHas("CVE-2019-18935", "telerik.web.ui.webresource.axd", "type=rau"),    // Telerik UI
	cvePath("CVE-2017-9248", "telerik.web.ui.dialoghandler.aspx"),                 // Telerik UI
	cvePathHas("CVE-2024-23897", "/cli", "remoting=false"),                        // Jenkins CLI
	cvePathHas("CVE-2021-22205", "/uploads/user", "at&tform"),                     // GitLab ExifTool
	cvePathHas("CVE-2022-36804", "/rest/api/", "--exec"),                          // Bitbucket
	cvePath("CVE-2023-22518", "/json/setup-restore"),                              // Confluence
	cvePath("CVE-2019-11581", "/secure/contactadministrators"),                    // Jira
	cvePath("CVE-2023-20887", "/saas./resttosaasservlet"),                         // VMware Aria Operations for Networks
	cvePath("CVE-2025-37164", "/rest/id-pools/executecommand"),                    // HPE OneView
	cvePathHas("CVE-2025-61757", "groovyscriptstatus", ";.wadl"),                  // Oracle Identity Manager
	cvePathHas("CVE-2022-46169", "/remote_agent.php", "poller_id"),                // Cacti
	cvePath("CVE-2022-23131", "/index_sso.php"),                                   // Zabbix
	cvePath("CVE-2021-29441", "/nacos/v1/auth/users"),                             // Nacos
	cvePath("CVE-2022-24112", "/apisix/batch-requests"),                           // Apache APISIX
	cvePath("CVE-2019-7609", "/api/timelion/run"),                                 // Kibana
	cvePathHas("CVE-2015-1427", "/_search", "script_fields"),                      // Elasticsearch
	{id: "CVE-2017-12615", method: http.MethodPut, path: []string{".jsp/"}},       // Tomcat
	cvePathHas("CVE-2025-24893", "solrsearch", "{{async"),                         // XWiki
	cvePathHas("CVE-2025-57819", "/admin/ajax.php", "module=freepbx", "endpoint"), // FreePBX
	cvePath("CVE-2025-48827", "replaceadtemplate"),                                // vBulletin
	cvePath("CVE-2023-34960", "/main/webservices/additional_webservices.php"),     // Chamilo
	cvePath("CVE-2023-4220", "/bigupload/inc/bigupload.php"),                      // Chamilo
	cveHas("CVE-2024-8517", "bigup_retrouver_fichiers"),                           // SPIP
	cveHas("CVE-2023-27372", "page=spip_pass", "oubli="),                          // SPIP
	// WordPress-Plugins
	cvePath("CVE-2024-25600", "/bricks/v1/render_element"),                      // Bricks Builder
	cveHas("CVE-2024-10924", "reallysimplessl/v1/two_fa/skip_onboarding"),       // Really Simple Security
	cvePath("CVE-2024-27956", "/wp-automatic/inc/csv.php"),                      // WP Automatic
	cvePath("CVE-2023-6553", "/backup-backup/includes/backup-heart.php"),        // Backup Migration
	cvePath("CVE-2020-25213", "/wp-file-manager/lib/php/connector.minimal.php"), // WP File Manager
	// zweites Halbjahr 2026 (Merkmale aus veroeffentlichten Erkennungsregeln und Berichten)
	cveHas("CVE-2026-63030", "/batch/v1", "author__not_in"), // WordPress (wp2shell)
	cveHas("CVE-2026-63030", "/batch/v1", "author_exclude"),
	cveHas("CVE-2026-63030", "user-agent: wp2shell"),
	cveHas("CVE-2026-41940", "whostmgrsession=", "authorization: basic "),                             // cPanel & WHM
	cvePath("CVE-2026-39987", "/terminal/ws"),                                                         // marimo
	{id: "CVE-2026-55255", method: http.MethodPost, path: []string{"/api/v1/responses"}},              // Langflow
	cvePath("CVE-2026-33017", "/api/v1/build_public_tmp/"),                                            // Langflow
	cvePathHas("CVE-2026-48282", "/cfide/main/ide.cfm", "action=fileio"),                              // Adobe ColdFusion
	cvePathHas("CVE-2026-35616", "/api/v1/fabric_device_auth/fortigate/init", "x-ssl-client-verify:"), // FortiClient EMS
	cveRaw("CVE-2026-76504", "/%6a_security_check"),                                                   // Cisco Catalyst SD-WAN Manager
	cvePath("CVE-2026-76460", "/admin/api/mnt/session/activelist"),                                    // Cisco ISE
	cvePath("CVE-2026-93616", "/cpmws/upgradesvcremote"),                                              // Check Point Security Management
	cvePathHas("CVE-2026-129448", "/roller-services/xmlrpc", "ex:serializable"),                       // Apache Roller
	cvePath("CVE-2026-75650", "/paypal/transparent/response/"),                                        // Adobe Commerce (StyleSmuggler)
	cvePathHas("CVE-2026-85706", "/api/v4/", "file.path"),                                             // GitLab
	cvePathHas("CVE-2026-21589", "/download/resources/", "..::."),                                     // Jira / Confluence
	cvePath("CVE-2026-2652", "/ajax-api/3.0/jobs/"),                                                   // MLflow
	// KI- und Entwickler-Dienste
	{id: "CVE-2023-48022", method: http.MethodPost, path: []string{"/api/jobs"}, has: []string{"entrypoint"}}, // Ray
	{id: "CVE-2024-37032", method: http.MethodPost, path: []string{"/api/pull"}, has: []string{"../"}},        // Ollama
	cvePathHas("CVE-2023-1177", "/mlflow/", "file:/"),                                                         // MLflow
	cvePath("CVE-2024-1561", "/component_server"),                                                             // Gradio
	{id: "CVE-2025-11953", method: http.MethodPost, path: []string{"/open-url"}},                              // React Native Metro
}

// sensorCVE liefert die Nummer der Luecke, nach der die Anfrage aussieht ("" = keine).
func sensorCVE(r *http.Request, body []byte) string {
	raw := r.RequestURI
	if raw == "" {
		raw = r.URL.RequestURI()
	}
	raw = strings.ToLower(raw)
	dec := strings.ToLower(sensorUnescape(sensorUnescape(raw)))
	path := dec
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	var sb strings.Builder
	sb.WriteString(dec)
	keys := make([]string, 0, len(r.Header))
	for k := range r.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range r.Header[k] {
			sb.WriteByte('\n')
			sb.WriteString(strings.ToLower(k))
			sb.WriteString(": ")
			sb.WriteString(strings.ToLower(v))
		}
	}
	if len(body) > 0 {
		b := strings.ToLower(string(body))
		sb.WriteByte('\n')
		sb.WriteString(b)
		sb.WriteByte('\n')
		sb.WriteString(sensorUnescape(b))
	}
	hay := sb.String()
	all := func(s string, subs []string) bool {
		for _, x := range subs {
			if !strings.Contains(s, x) {
				return false
			}
		}
		return true
	}
	for _, c := range sensorCVERules {
		if c.method != "" && c.method != r.Method {
			continue
		}
		if all(path, c.path) && all(hay, c.has) && all(raw, c.raw) {
			return c.id
		}
	}
	return ""
}
