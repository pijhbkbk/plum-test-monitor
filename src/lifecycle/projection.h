#pragma once

/* Input is the validated Metal plan in the export transaction. Dependency
 * names are registered step IDs. Never emit arguments, launch bindings or
 * display identifiers. Order the rows before the aggregate. Explicit json()
 * preserves arrays across SQLite builds with different subtype propagation. */
#define PTM_SUMMARY_SQL \
    "select json_object('version',1,'adapter',body->>'adapter','profile'," \
    "json_remove(body->'profile','$.identity','$.run_id','$.display_target_id'),'steps',json((select " \
    "json_group_array(json_object('id',id,'mode',spec->>'mode','side',spec->>'" \
    "side','stage',spec->>'stage','unit',unit,'timeout_ms',spec->>'timeout_ms'" \
    ",'depends',json(spec->'depends'))) from " \
    "(select id,unit,spec from steps order by ord)))) from plan"
