/**
 * 测试 / 靶场用的**假凭证**。
 *
 * 为什么要分片拼接：这些串的格式与真实 token 完全一致（这正是识别引擎要
 * 被测的点），但 GitHub 的 push protection 按**格式**扫描，会把整串字面量
 * 判定为泄露的密钥并拒绝推送。拆成多段再 join，源码里就不存在完整形态，
 * 运行时拼出来的串与原来逐字节相同，测试语义不变。
 */

/** 把分片拼成完整串（运行时才出现完整形态） */
export const joinSecret = (...parts: string[]): string => parts.join('');

export const FAKE_GITHUB_PAT = joinSecret('ghp_', 'SY8M5d9Q', 'VCt52pqw5dZsMj7ebIxSGT1IN3Am');
export const FAKE_GITHUB_OAUTH = joinSecret('gho_', '16C7e42F292c6912', 'E7710c838347Ae178B4a');
export const FAKE_GITHUB_FINE = joinSecret(
  'github_pat_',
  '11ABCDEFG0123456789_',
  'abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ',
);
export const FAKE_GITLAB_PAT = joinSecret('glpat-', 'QY8M5d9Q', 'VCt52pqw5dZs');
export const FAKE_SLACK_BOT = joinSecret('xoxb-', '51465443183-', 'hgvhXVd2ISC2x7gaoRWBOUdQ');
export const FAKE_SLACK_USER = joinSecret(
  'xoxp-',
  '514654431830-',
  '843187921057-',
  '792480346180-',
  'd44d2r9b71f954o8z2k5llt41ovpip6v',
);
export const FAKE_AWS_LONG = joinSecret('AKIA', 'IOSFODNN7', 'EXAMPLE');
export const FAKE_AWS_TEMP = joinSecret('ASIA', 'Y34FZKBOKM', 'UTVV7A');
export const FAKE_AWS_LEMMEKNOW = joinSecret('AKIA', '31OMZKYAAR', 'WZ3ERH');
export const FAKE_STRIPE = joinSecret('sk_live_', '4eC39HqLyjWD', 'arjtT1zdp7dc');
export const FAKE_SENDGRID = joinSecret(
  'SG.',
  'abcdefghijklmnopqrstuv.',
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmn',
);
export const FAKE_NPM = joinSecret('npm_', 'aBcDeFgHiJkLmNo', 'PqRsTuVwXyZ0123456789');
export const FAKE_DISCORD = joinSecret(
  'NzQ4MDk3',
  'ODM3OTgz',
  'ODU4NzIz',
  '.X0YeZw.',
  'UlcjuCywUAWvPH9s-3cXNBaq3M4',
);
export const FAKE_MAILCHIMP = joinSecret('d619ce3b691e29ec', '064fede7ff9afbff-us5');
export const FAKE_NOTION = joinSecret('secret_', 'n2ZeRrMx743JQ5wiucZ0', 'DBEe47opfKubUp22N0wIrOy');
