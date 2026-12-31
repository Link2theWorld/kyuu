// The companies that rent out servers. providers.go finds the one of a server, and providers/ has the logos.
const NAMES = {
  aliyun: ['阿里云', 'Alibaba Cloud'], att: 'AT&T', aws: 'AWS', azure: 'Azure', bandwagon: ['搬瓦工', 'BandwagonHost'], buyvm: 'BuyVM', cloudcone: 'CloudCone',
  contabo: 'Contabo', dedione: 'DediOne', digitalocean: 'DigitalOcean', dmit: 'DMIT', gcp: 'Google Cloud', hetzner: 'Hetzner', hostinger: 'Hostinger', huawei: ['华为云', 'Huawei Cloud'],
  ionos: 'IONOS', linode: 'Linode', netcup: 'netcup', ntt: 'NTT', oracle: 'Oracle Cloud', ovh: 'OVH', ppflight: 'PPFlight', racknerd: 'RackNerd', rainyun: ['雨云', 'RainYun'],
  scaleway: 'Scaleway', tencent: ['腾讯云', 'Tencent Cloud'], ucloud: 'UCloud', upcloud: 'UpCloud', volcengine: ['火山引擎', 'Volcengine'], vultr: 'Vultr',
};
const PNG = ['bandwagon', 'buyvm', 'cloudcone', 'dedione', 'dmit', 'ntt', 'racknerd', 'rainyun', 'tencent', 'ucloud', 'volcengine'];

export const PROVIDERS = Object.keys(NAMES);
export const hostName = (t, id) => [NAMES[id]].flat().at(t.at ? -1 : 0);
export const logo = (id) => `/assets/providers/${id}.${PNG.includes(id) ? 'png' : 'svg'}`;
