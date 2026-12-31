#include "assembly.h"
#include "adapter.h"
#include "metal.h"
#include "ptm.h"
#include <mach-o/loader.h>

// All replay/test plans are restricted to the bundled image. Native programs
// require an absolute canonical path and an explicit SHA-256 pin.
int ptm_image(const char *image, const char *hash, char path[PATH_MAX]) {
    if (simulated && !SAME(image, "fixture"))
        return 0;
    if (simulated) {
        if (snprintf(path, PATH_MAX, "%s/ptm-fixture", bin) >= PATH_MAX)
            return 0;
    } else if (*image != '/' || strlcpy(path, image, PATH_MAX) >= PATH_MAX || strlen(hash) != 64)
        return 0;
    char real[PATH_MAX], actual[65];
    if (!realpath(path, real) || !SAME(real, path) || access(path, X_OK) || !ptm_hash(path, actual) ||
        (*hash && !SAME(hash, actual)))
        return 0;
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    struct mach_header_64 h;
    if (fd < 0)
        return 0;
    int ok = read(fd, &h, sizeof h) == sizeof h && h.magic == MH_MAGIC_64 && h.filetype == MH_EXECUTE &&
             h.cputype == CPU_TYPE_ARM64;
    close(fd);
    return ok;
}
void ptm_plan(const char *data) {
    if (!ptm_int("select json_valid(%Q)", data) || strstr(data, "\\u0000"))
        ptm_die("计划 JSON 无效");
    ptm_sql("create table plan(body text not null); insert into plan values(%Q);", data);
    if (!ptm_int("select json_type(body,'$.version')='integer' and body->>'version'=1 and "
                 "json_type(body,'$.name')='text' and length(trim(body->>'name')) between 1 and 120 "
                 "and json_type(body,'$.steps')='array' and json_array_length(body,'$.steps') between "
                 "1 and 512 and body->>'adapter' in "
                 "('native','fixture','replay','metal_fixture','godot_metal_ac_v1') from plan") ||
        ptm_int("select exists(select 1 from plan,json_tree(body) where key is not null group by "
                "parent,key having count(*)>1)"))
        ptm_die("计划版本、名称、适配器或步骤无效");
    if (ptm_int("select json_type(body,'$.until_utc_s') is not null and "
                "(json_type(body,'$.until_utc_s')!='integer' or body->>'until_utc_s'<=0) from plan"))
        ptm_die("授权截止时间无效");
    simulated = ptm_int("select body->>'adapter' in ('fixture','replay','metal_fixture') from plan");
    metal_plan = ptm_int("select body->>'adapter' in ('godot_metal_ac_v1','metal_fixture') from plan");
    if (metal_plan) {
        char issues[16384] = {0};
        if (ptm_metal_plan(data, simulated, issues, sizeof issues))
            ptm_die(*issues ? issues : "Metal 绑定缺失");
        if (*issues)
            puts(issues);
        if (!simulated)
            puts("真实适配器仅预览。需要独立现场授权及本地明确确认，普通启动不可用于本计划。");
    }
    if (ptm_int("select body->>'adapter'='replay' from plan") && ptm_adapter_plan(data))
        ptm_die("回放输入不符合协议");
    ptm_sql(
        "create table steps(ord integer primary key,id text unique not null,spec text,unit text,sha "
        "text,state text default 'ready',version integer default 0,next_ns integer default 0,block "
        "text default '');"
        "insert into steps(ord,id,spec,unit) select key+1,value->>'id',value,value->>'unit' from "
        "plan,json_each(body,'$.steps');");
    if (ptm_int(
            "select count(*) from steps where not coalesce(("
            "json_type(spec,'$.id')='text' and length(id) between 1 and 63 and id not glob "
            "'*[^A-Za-z0-9_.-]*' and id not in ('-','.','..') "
            "and length(unit) between 1 and 63 and unit not glob '*[^A-Za-z0-9_.-]*' and "
            "json_type(spec,'$.unit')='text' "
            "and json_type(spec,'$.resource')='text' and length(spec->>'resource') between 1 and 63 "
            "and spec->>'resource' not glob '*[^A-Za-z0-9_.-]*' "
            "and json_type(spec,'$.args')='array' and json_array_length(spec,'$.args')<=48 and not "
            "exists(select 1 from json_each(spec,'$.args') where type!='text' or length(value)>4096) "
            "and json_type(spec,'$.depends')='array' and not exists(select 1 from "
            "json_each(spec,'$.depends') d where d.type!='text' or d.value not in (select id from "
            "steps)) "
            "and json_type(spec,'$.timeout_ms')='integer' and spec->>'timeout_ms' between 10 and "
            "86400000 "
            "and json_type(spec,'$.input')='text' and length(spec->>'input') between 1 and 4096 and "
            "spec->>'cwd'='attempt' and spec->>'success'=case when (select body->>'adapter' from plan) "
            "in ('godot_metal_ac_v1','metal_fixture') then 'metal' else 'receipt' end "
            "and json_type(spec,'$.image')='text' and (json_type(spec,'$.stall_ms') is null or "
            "(json_type(spec,'$.stall_ms')='integer' and spec->>'stall_ms' between 10 and "
            "86400000))),0)"))
        ptm_die("缺少有效步骤字段、依赖或时限");
    if (ptm_int("select count(*) from steps where json_type(spec,'$.after_attempts') is not null and "
                "not coalesce(json_extract(spec,'$.after_attempts.point') in (select id from steps) "
                "and json_type(spec,'$.after_attempts.minimum')='integer' and "
                "json_extract(spec,'$.after_attempts.minimum') between 1 and 1000,0)"))
        ptm_die("无效尝试依赖");
    if (ptm_int("with recursive direct(a,b) as (select steps.id,value from "
                "steps,json_each(spec,'$.depends') union select "
                "id,json_extract(spec,'$.after_attempts.point') from steps where "
                "json_type(spec,'$.after_attempts') is not null), edges(a,b) as (select * from direct "
                "union select e.a,d.b from edges e join direct d on d.a=e.b) select exists(select 1 "
                "from edges where a=b)"))
        ptm_die("依赖环");
    if (ptm_int("select count(*) from (select unit from steps where unit!='point' group by unit having "
                "count(*)!=2 or max(ord)-min(ord)!=1)"))
        ptm_die("恢复对必须相邻");
    if (ptm_int("select count(*) from steps p join steps s on s.unit=p.unit and s.ord=p.ord+1 where "
                "p.unit!='point' and p.id not in (select value from json_each(s.spec,'$.depends'))"))
        ptm_die("第二臂必须依赖第一臂");
    if (ptm_int("select count(*) from steps a join steps b on b.unit=a.unit and b.ord=a.ord+1 where "
                "a.unit!='point' and "
                "(coalesce(a.spec->>'mode','generic')!=coalesce(b.spec->>'mode','generic') or "
                "a.spec->>'side'=b.spec->>'side')"))
        ptm_die("配对模式或侧别不一致");
    int n = ptm_int("select count(*) from steps");
    for (int i = 1; i <= n; i++) {
        char path[PATH_MAX], sha[65];
        if (metal_plan && simulated && i >= 6) {
            int role = ptm_metal_role(ptm_text("select id from steps where ord=%d", i));
            char expected[65];
            if (!ptm_fixture_source(role, path, expected) || !ptm_hash(path, sha) ||
                !SAME(expected, sha))
                ptm_die("演练程序与构建时固定的副本不符");
        } else if (!ptm_image(ptm_text("select spec->>'image' from steps where ord=%d", i),
                       ptm_text("select spec->>'sha256' from steps where ord=%d", i), path) ||
            !ptm_hash(path, sha))
            ptm_die("镜像未绑定或身份不符");
        ptm_sql("update steps set sha=%Q where ord=%d", sha, i);
    }
}
