/* Embedded System Laboratory: read the latest 100 packet lines as CGI. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#define LOG_PATH "/var/www/log/http.log"
#define N 100
#define SIZE 8192
struct Stats { unsigned http, https, other; };
int classify_by_port(int srcPortInt, int dstPortInt) {
    if (srcPortInt == 80 || dstPortInt == 80) return 1;
    if (srcPortInt == 443 || dstPortInt == 443) return 2;
    return 0;
}
struct Stats update_stats(struct Stats s, int srcPortInt, int dstPortInt) {
    switch (classify_by_port(srcPortInt, dstPortInt)) {
        case 1: ++s.http; break;
        case 2: ++s.https; break;
        default: ++s.other;
    }
    return s;
}
static int port(const char *s) {
    const char *p = strrchr(s, '.');
    if (!p || !isdigit((unsigned char)p[1])) return -1;
    char *end; long n = strtol(p+1, &end, 10);
    return *end || n > 65535 ? -1 : (int)n;
}
static void html(const char *s) {
    for (; *s; ++s) switch (*s) {
        case '&': fputs("&amp;", stdout); break;
        case '<': fputs("&lt;", stdout); break;
        case '>': fputs("&gt;", stdout); break;
        case '"': fputs("&quot;", stdout); break;
        case '\'': fputs("&#39;", stdout); break;
        default: putchar((unsigned char)*s);
    }
}
static void cell(const char *s) { fputs("<td>",stdout); html(s); fputs("</td>",stdout); }
int main(void) {
    static char lines[N][SIZE];
    char line[SIZE]; size_t count=0;
    struct Stats stats={0,0,0};
    printf("Content-Type: text/html; charset=UTF-8\r\n\r\n");
    puts("<!doctype html><html lang='zh-Hant'><meta charset='UTF-8'><title>Packet monitor</title><style>body{font-family:sans-serif;margin:24px}table{border-collapse:collapse;width:100%}td,th{border:1px solid #aaa;padding:8px;text-align:left;overflow-wrap:anywhere}th{background:#e7eef5}</style><h1>HTTP / HTTPS Packet Monitor</h1><p>Latest 100 log lines | Refresh the browser to update.</p>");
    FILE *fp=fopen(LOG_PATH,"r");
    if (!fp) { puts("<p>Cannot read /var/www/log/http.log. Check file and permissions.</p></html>"); return 0; }
    while (fgets(line,sizeof line,fp)) {
        size_t len=strlen(line);
        if (len && line[len-1]=='\n') line[--len]='\0';
        else if (!feof(fp)) { int c; while ((c=fgetc(fp))!='\n' && c!=EOF) {} }
        if (len && line[len-1]=='\r') line[--len]='\0';
        if (!len) continue;
        memcpy(lines[count%N],line,len+1); ++count;
    }
    fclose(fp);
    puts("<table><thead><tr><th>Time</th><th>Source</th><th>Destination</th><th>Information</th><th>Type</th></tr></thead><tbody>");
    for (size_t i=count>N?count-N:0;i<count;++i) {
        char time[64], proto[16], src[256], dst[256]; int pos=0;
        const char *p=lines[i%N];
        const char *q=strstr(p," IP");
        if (q && sscanf(p,"%63s",time)==1 && sscanf(q,"%15s %255s > %255s %n",proto,src,dst,&pos)==3 && pos>0 && (!strcmp(proto,"IP") || !strcmp(proto,"IP6"))) {
            size_t len=strlen(dst); if (len && dst[len-1]==':') dst[len-1]='\0';
            int a=port(src),b=port(dst),type=classify_by_port(a,b);
            stats=update_stats(stats,a,b);
            fputs("<tr>",stdout); cell(time); cell(src); cell(dst); cell(q+pos); cell(type==1?"HTTP":type==2?"HTTPS":"Other"); puts("</tr>");
        } else { fputs("<tr><td colspan='5'>",stdout); html(p); puts("</td></tr>"); }
    }
    if (!count) puts("<tr><td colspan='5'>No packets yet. Generate test traffic.</td></tr>");
    printf("</tbody></table><p>Parsed packets in displayed window: HTTP %u | HTTPS %u | Other %u</p></html>\n",stats.http,stats.https,stats.other);
    return 0;
}
