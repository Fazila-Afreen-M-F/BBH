p='runner/worker.go'
s=open(p).read()
a='import (\n\t"io"\n'
b='\tresp, err := c.client.Get(url)\n'
assert s.count(a)==1 and s.count(b)==1
s=s.replace(a,'import (\n\t"io"\n\t"net/http"\n')
new='''\treq, rerr := http.NewRequest("GET", url, nil)
\tif rerr != nil {
\t\treturn Result{ResStatus: ResultHTTPError, Status: aurora.Red("HTTP ERROR"), Entry: Fingerprint{}, ResponseBody: ""}
\t}
\tfor _, h := range [][2]string{
\t\t{"User-Agent", "Mozilla/5.0 BugBounty/42 (YWH) Oxidizer CS_YWH/BB oxidizer@wearehackerone.com [InspectivTester]"},
\t\t{"X-Bug-Bounty", "HackerOne-Oxidizer"},
\t\t{"X-Bugcrowd-Research", "Oxidizer"},
\t\t{"X-Intigriti-Research", "Oxidizer"},
\t\t{"X-YesWeHack-Research", "Oxidizer"},
\t\t{"X-HackenProof-Research", "Oxidizer"},
\t\t{"X-Inspectiv-Tester", "Fazila"},
\t\t{"X-HackerOne-DailyPay-Research", "oxidizer"},
\t\t{"X-hackerone", "oxidizer"},
\t\t{"HackerOne", "oxidizer"},
\t\t{"X-HackerOne-Research", "Oxidizer"},
\t\t{"X-HackerOne-Researcher", "Oxidizer"},
\t\t{"X-HackerOne-Bugbounty", "HackerOne-Oxidizer"},
\t\t{"X-VFC-VDP", "HackerOne-Oxidizer"},
\t\t{"X-Bugcrowd-Ninja", "Oxidizer"},
\t\t{"X-Bug-Hunter", "true"},
\t\t{"X-Request-Purpose", "Research"},
\t} {
\t\treq.Header.Set(h[0], h[1])
\t}
\tresp, err := c.client.Do(req)
'''
s=s.replace(b,new)
open(p,'w').write(s)
print("patched")
