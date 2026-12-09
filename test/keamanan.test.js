// Test regresi keamanan (pertemuan 14): mengunci perbaikan keamanan dari pertemuan 12
// agar tidak hilang lagi tanpa ketahuan. Dijalankan otomatis oleh pipeline CI (job unit-api).
const { createApp } = require('../src/app');
const { createRepo } = require('../src/repo');
const { createKrsService } = require('../src/krsService');

describe('Regresi keamanan', () => {
  let server, base;
  beforeAll((done) => {
    server = createApp(createKrsService(createRepo())).listen(0, () => {
      base = `http://localhost:${server.address().port}`;
      done();
    });
  });
  afterAll((done) => {
    server.closeAllConnections();
    server.close(done);
  });

  // OWASP A02 Security Misconfiguration
  test('halaman /app mengirim header keamanan (nosniff, anti-clickjacking, CSP)', async () => {
    const res = await fetch(`${base}/app`);
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    expect(res.headers.get('x-frame-options')).toBe('DENY');
    expect(res.headers.get('content-security-policy')).toContain("frame-ancestors 'none'");
    expect(res.headers.get('x-powered-by')).toBeNull();
  });

  // OWASP A10 Mishandling of Exceptional Conditions
  test('body raksasa (2 MB) ditolak 413', async () => {
    const besar = JSON.stringify({ nim: 'X'.repeat(2 * 1024 * 1024), kodeMk: 'TI701' });
    const res = await fetch(`${base}/krs`, { method: 'POST', body: besar });
    expect(res.status).toBe(413);
  });
});
