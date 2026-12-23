import * as https from 'https';

export interface ThreatIntelItem {
  cveID: string;
  vendorProject: string;
  product: string;
  vulnerabilityName: string;
  dateAdded: string;
  shortDescription: string;
  knownRansomwareCampaignUse?: string;
}

export class DynamicIntelEngine {
  private static cachedData: ThreatIntelItem[] = [];
  private static lastFetch: number = 0;
  private static readonly CACHE_TTL = 1000 * 60 * 60;

  public static async getLatestIntel(): Promise<ThreatIntelItem[]> {
    if (this.cachedData.length > 0 && (Date.now() - this.lastFetch) < this.CACHE_TTL) {
      return this.cachedData;
    }

    return new Promise((resolve) => {
      const url = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
      
      https.get(url, (res) => {
        let data = '';
        res.on('data', (chunk) => data += chunk);
        res.on('end', () => {
          try {
            const parsed = JSON.parse(data);
            if (parsed && Array.isArray(parsed.vulnerabilities)) {
              const sorted = parsed.vulnerabilities.sort((a: any, b: any) => {
                return new Date(b.dateAdded).getTime() - new Date(a.dateAdded).getTime();
              });
              this.cachedData = sorted.slice(0, 10);
              this.lastFetch = Date.now();
              resolve(this.cachedData);
            } else {
              resolve(this.cachedData);
            }
          } catch (e) {
            console.error('Failed to parse threat intel:', e);
            resolve(this.cachedData);
          }
        });
      }).on('error', (e) => {
        console.error('Failed to fetch threat intel:', e);
        resolve(this.cachedData);
      });
    });
  }
}
