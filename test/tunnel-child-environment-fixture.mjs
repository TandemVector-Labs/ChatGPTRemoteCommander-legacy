const snapshot=Object.fromEntries(Object.entries(process.env).sort(([a],[b])=>a.localeCompare(b)));
process.stdout.write(JSON.stringify(snapshot)+'\n');
