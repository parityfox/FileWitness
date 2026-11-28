"""Browser tests for the HTML report (headless Chrome via Playwright).
Usage: python3 report_browser_test.py <dir with report-demo.html, report-xss.html, report-empty.html, report-100k.html>
"""
import json, re, sys, time, csv, io, os
from collections import Counter
from playwright.sync_api import sync_playwright

D = sys.argv[1]
passed = failed = 0
def check(ok, name):
    global passed, failed
    passed += ok; failed += (not ok)
    print(("  PASS  " if ok else "  FAIL  ") + name)

def data_of(path):
    s = open(path, encoding='utf-8').read()
    return json.loads(re.search(r'id="rowData">(.*?)</script>', s, re.S).group(1))

def kpi(pg):
    return {pg.eval_on_selector(f'#kpis .kpi:nth-child({i}) .l', 'e=>e.textContent'): int(pg.eval_on_selector(f'#kpis .kpi:nth-child({i}) .v', 'e=>e.textContent').replace(',', '')) for i in range(1, 9)}

def rows_shown(pg):
    return int(pg.text_content('#countLbl').split()[0].replace(',', ''))

def table_actions(pg):
    return set(pg.eval_on_selector_all('#tbody .tag', 'els=>els.map(e=>e.textContent)'))

with sync_playwright() as p:
    b = p.chromium.launch(executable_path='/usr/bin/google-chrome')

    def open_page(name):
        ctx = b.new_context(accept_downloads=True, viewport={'width': 1440, 'height': 1000})
        pg = ctx.new_page()
        errors, dialogs = [], []
        pg.on('pageerror', lambda e: errors.append(str(e)))
        pg.on('console', lambda m: errors.append(m.text) if m.type == 'error' else None)
        pg.on('dialog', lambda d: (dialogs.append(d.message), d.dismiss()))
        t = time.time()
        pg.goto('file://' + os.path.abspath(os.path.join(D, name)))
        pg.wait_for_selector('#tbody tr')
        return pg, errors, dialogs, time.time() - t

    # ---------------------------------------------------------------- demo report: every feature
    print('Demo report - features')
    rows = data_of(os.path.join(D, 'report-demo.html'))
    pg, errors, dialogs, _ = open_page('report-demo.html')
    by = Counter(r[3] for r in rows)
    k = kpi(pg)
    check(k['Activities'] == len(rows), f"Activities tile = {len(rows)} rows")
    check(k['Users'] == len({r[2] for r in rows}), "Users tile = distinct users")
    check(k['Files / folders'] == len({r[5] for r in rows}), "Files tile = distinct paths")
    check(k['Deleted'] == by['Deleted'] and k['Modified'] == by['Modified'] and k['Moved / renamed'] == by['Moved/Renamed'], "action tiles match data")
    check(k['Permission changes'] == by['Permissions changed'] + by['Owner changed'], "permission tile includes ownership changes")
    check(rows_shown(pg) == len(rows), "table shows all rows")
    first_times = pg.eval_on_selector_all('#tbody tr td:first-child .mono:first-child', 'els=>els.map(e=>e.textContent)')
    check(first_times == sorted(first_times, reverse=True), "default sort: newest first")
    check(len(pg.query_selector_all('#tbody tr')) == min(200, len(rows)), "paging: 200 rows per page")

    pg.click('.kpi.click[data-a="Deleted"]')
    check(table_actions(pg) == {'Deleted'} and rows_shown(pg) == by['Deleted'], "click Deleted tile -> only deletes")
    pg.click('#allChip')
    check(rows_shown(pg) == len(rows), "All chip restores everything")
    pg.click('#chips .chip[data-a="Opened"]')
    check('Opened' not in table_actions(pg) and rows_shown(pg) == len(rows) - by['Opened'], "toggle chip hides an action")
    pg.click('#chips .chip[data-a="Opened"]')
    check(rows_shown(pg) == len(rows), "toggle chip again shows it")

    pg.fill('#q', 'salary revision'); pg.wait_for_timeout(400)
    exp = sum(1 for r in rows if all(t in (r[5]+' '+r[2]+' '+r[6]+' '+r[7]+' '+r[8]+' '+r[10]).lower() for t in ['salary', 'revision']))
    check(rows_shown(pg) == exp and exp > 0, f"search (multi-word) -> {exp} rows")
    pg.fill('#q', 'zzzz-no-match'); pg.wait_for_timeout(400)
    check(rows_shown(pg) == 0 and 'No activity matches' in pg.text_content('#tbody'), "search with no match shows empty message")
    pg.fill('#q', ''); pg.wait_for_timeout(400)

    pg.click('#tbody .u >> nth=0')
    u = pg.text_content('#pills .pill')
    user = u.replace('User: ', '').rstrip('×').strip()
    check(rows_shown(pg) == sum(1 for r in rows if r[2] == user), "click user -> that user's activity only")
    pg.click('#pills a')
    check(rows_shown(pg) == len(rows), "remove user pill")
    pg.click('#tbody .file a >> nth=0')
    path = pg.text_content('#pills .pill').replace('File history: ', '').rstrip('×').strip()
    check(rows_shown(pg) == sum(1 for r in rows if r[5] == path), "click file -> full history of that file")
    pg.click('#pills a')
    pg.click('#topUsers .hbar >> nth=0')
    check(pg.text_content('#pills .pill').startswith('User:'), "top-users bar click filters by user")
    pg.click('#pills a')
    pg.click('#topFiles .hbar >> nth=0')
    check(pg.text_content('#pills .pill').startswith('File history:'), "top-files bar click opens file history")
    pg.click('#pills a')

    pg.select_option('#itemType', 'Folder')
    check(rows_shown(pg) == sum(1 for r in rows if r[4] == 'Folder'), "item type filter: folders")
    pg.select_option('#itemType', '')

    day = sorted(r[0] for r in rows)[len(rows)//2][:10]
    pg.fill('#from', day + 'T00:00'); pg.dispatch_event('#from', 'change')
    pg.fill('#to', day + 'T23:59'); pg.dispatch_event('#to', 'change')
    check(rows_shown(pg) == sum(1 for r in rows if r[0][:10] == day), "date range filter (one day)")
    pg.click('#resetBtn')
    check(rows_shown(pg) == len(rows) and pg.input_value('#from') == '', "Reset clears all filters")

    pg.click('#timeline rect.hit >> nth=-1')
    check(pg.input_value('#from') != '' and rows_shown(pg) <= len(rows), "timeline bar click zooms to that period")
    pg.click('#resetBtn')

    pg.click('#thead th[data-k="u"]')
    users = pg.eval_on_selector_all('#tbody .u', 'els=>els.map(e=>e.textContent)')
    check(users == sorted(users), "sort by user ascending")
    pg.click('#thead th[data-k="u"]')
    users = pg.eval_on_selector_all('#tbody .u', 'els=>els.map(e=>e.textContent)')
    check(users == sorted(users, reverse=True), "sort by user descending")
    pg.click('#thead th[data-k="c"]')
    counts = [int(x.replace(',', '')) for x in pg.eval_on_selector_all('#tbody tr td:nth-child(7)', 'els=>els.map(e=>e.textContent)')]
    check(counts == sorted(counts, reverse=True), "sort by count")
    pg.click('#resetBtn')

    pg.click('.kpi.click[data-a="Deleted"]')
    with pg.expect_download() as dl:
        pg.click('#exportBtn')
    content = open(dl.value.path(), encoding='utf-8-sig').read()
    recs = list(csv.reader(io.StringIO(content)))
    check(recs[0][:4] == ['Time', 'LastTime', 'User', 'Action'] and len(recs) - 1 == by['Deleted'] and all(r[3] == 'Deleted' for r in recs[1:]), "Export CSV exports exactly the filtered rows")
    check(errors == [] and dialogs == [], "no JavaScript errors" + (": " + "; ".join(errors[:3]) if errors else ""))
    pg.screenshot(path=os.path.join(D, 'shot-demo.png'))
    pg.context.close()

    # ---------------------------------------------------------------- XSS
    print('Security - malicious file/user names')
    pg, errors, dialogs, _ = open_page('report-xss.html')
    pg.wait_for_timeout(500)
    pg.click('#tbody .file a'); pg.click('#pills a'); pg.hover('#topFiles .hbar')
    with pg.expect_download() as dl:
        pg.click('#exportBtn')
    xcsv = open(dl.value.path(), encoding='utf-8-sig').read()
    check(dialogs == [], "no script executed from file/user/IP names")
    check(pg.query_selector('img[src="x"]') is None and pg.query_selector('svg[onload]') is None, "no injected elements in the page")
    check("</script><script>alert('x')</script>.docx" in pg.text_content('#tbody'), "malicious name displayed as plain text")
    check('TEST<script>' in pg.text_content('#subtitle'), "server name escaped in header")
    check(errors == [], "no JavaScript errors")
    pg.context.close()

    # ---------------------------------------------------------------- empty
    print('Empty report')
    pg, errors, dialogs, _ = open_page('report-empty.html')
    check(kpi(pg)['Activities'] == 0 and 'No activity matches' in pg.text_content('#tbody'), "empty data shows zeros and a friendly message")
    check('No activity' in pg.text_content('#timeline'), "empty timeline message")
    check(errors == [], "no JavaScript errors")
    pg.context.close()

    # ---------------------------------------------------------------- 100k rows
    print('Large report (100,000 rows)')
    pg, errors, dialogs, load_s = open_page('report-100k.html')
    print(f"        loaded and rendered in {load_s:.1f} s")
    check(load_s < 15, "100k-row report opens in under 15 s")
    check(rows_shown(pg) == 100000, "all 100,000 rows available")
    t = time.time(); pg.fill('#q', 'dept3 file12'); pg.wait_for_function("document.getElementById('countLbl').textContent.indexOf('100,000') < 0", timeout=20000)
    print(f"        search across 100k rows: {time.time()-t:.2f} s")
    check(time.time() - t < 5, "search responds in under 5 s")
    pg.fill('#q', ''); pg.wait_for_timeout(600)
    for _ in range(3): pg.click('#next')
    check(pg.text_content('#pageInfo').startswith('Page 4 of 500'), "paging through 500 pages")
    pg.click('#prev')
    check(pg.text_content('#pageInfo').startswith('Page 3'), "previous page")
    check(errors == [], "no JavaScript errors")
    pg.context.close()
    b.close()

print()
print(f"ALL {passed} BROWSER TESTS PASSED" if failed == 0 else f"{failed} FAILED, {passed} passed")
sys.exit(1 if failed else 0)
