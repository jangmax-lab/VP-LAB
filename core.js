'use strict';
// A rule returns true for a policy violation. Missing evidence is handled centrally.
const engines = ['PostgreSQL','MySQL','MariaDB','Oracle'];
const levels = ['긴급','높음','주의','양호','미확인'];
const groups = ['접근 보안','서버 보안','복구·내구성','성능·용량'];
const rules = [];
function rule(id, group, severity, title, keys, test, advice, scope=engines) {
  rules.push({id, group:groups[group], severity, title, keys:keys.split(' '), test, advice, scope});
}
rule('SEC-01',0,1,'서비스 계정의 관리 권한','appAdmin',a=>a.appAdmin,
 '서비스 계정별 유효 권한을 확인하세요. 테스트 환경에서 최소 권한 역할로 업무를 재현하고 기존 역할 매핑을 보관하세요.');
rule('SEC-02',0,1,'접속 구간 암호화 미강제','tlsRequired',a=>!a.tlsRequired,
 '모든 원격 접속 경로의 TLS 정책을 확인하세요. 인증서 갱신과 구형 드라이버 호환성을 먼저 검증하세요.');
rule('SEC-03',0,2,'실패한 로그인 증가','failedLogins',a=>a.failedLogins>=20,
 '최근 15분간 실패 20건 이상입니다. 배포와 비밀번호 갱신 시각을 대조하세요. 침해 여부는 감사 로그로 별도 확인하세요.');
rule('SEC-04',0,1,'관리 작업 감사 공백','audit',a=>!a.audit,
 '관리 작업의 기록과 보관 정책을 확인하세요. 시험 이벤트가 수집되는지 검증하고 민감한 값은 마스킹하세요.');
rule('SEC-05',0,2,'기한을 넘긴 보안 패치','overduePatches',a=>a.overduePatches>0,
 '기한이 지난 권고를 공급사 문서 및 백포트 이력과 대조하세요. 스테이징에서 성능과 복구를 검증하세요.');
rule('SYS-01',1,1,'백업 저장소 권한 미분리','backupIsolated',a=>!a.backupIsolated,
 '운영 계정의 백업 삭제 권한을 검토하고 별도 복구 계정으로 복원 시험을 진행하세요.');
rule('SYS-02',1,2,'호스트 보안 로그 수집 중단','hostLogging',a=>!a.hostLogging,
 '수집기 상태와 최근 수신 시각을 확인하고 시험 로그로 전송 경로를 검증하세요.');
rule('SYS-03',1,1,'관리자 다중 인증 미적용','adminMfa',a=>!a.adminMfa,
 '관리자 접근 경로의 MFA 적용 범위를 확인하세요. 비상 계정 복구 절차를 먼저 검증하세요.');
rule('DB-01',2,1,'백업 경과 시간 초과','backupHours backupLimitHours',a=>a.backupHours>a.backupLimitHours,
 '최근 성공 백업이 허용 시간보다 오래됐습니다. 작업 실패 원인과 로그 연속성을 확인하고 격리 환경에서 복원하세요.');
rule('DB-02',2,2,'복구 훈련 주기 초과','restoreDays',a=>a.restoreDays>90,
 '마지막 복원 시험 후 90일이 지났습니다. 별도 환경에서 복원하고 데이터 정합성과 RTO를 기록하세요.');
rule('DB-03',2,1,'복제 지연 기준 초과','lagSeconds lagLimitSeconds',a=>a.lagSeconds>a.lagLimitSeconds,
 '전송 지연과 적용 지연을 분리하세요. 수신 위치와 적용 위치를 다시 측정하고 전환 전 정합성을 확인하세요.');
rule('OPS-01',3,1,'볼륨 사용률 90% 이상','diskPct',a=>a.diskPct>=90,
 '증가 속도와 여유 공간을 확인하고 증설 계획을 세우세요. DB 로그 파일을 직접 삭제하지 마세요.');
rule('OPS-02',3,2,'연결 사용률 85% 이상','connectionsPct',a=>a.connectionsPct>=85,
 '피크 시간의 풀 대기와 장기 유휴 연결을 확인하세요. 최대 연결 수를 바꾸기 전 메모리 여유를 검증하세요.');
rule('OPS-03',3,2,'장기 잠금 대기','lockSeconds',a=>a.lockSeconds>=60,
 '최장 대기 시간이 60초 이상입니다. 차단 세션과 트랜잭션 범위를 확인하고 임의 종료를 피하세요.');
rule('PG-01',2,0,'WAL 내구성 설정 경고','fsync',a=>!a.fsync,
 'fsync 비활성 상태입니다. 장애 시 손상 가능성을 검토하고 공식 절차에 따라 저장 장치 동기화와 복구 검증을 계획하세요.',['PostgreSQL']);
rule('PG-02',3,2,'자동 정리 설정 점검','autovacuum',a=>!a.autovacuum,
 '테이블별 정리 정책과 XID age를 확인하세요. 일반 autovacuum 비활성 시 수동 정리 계획을 검토하세요.',['PostgreSQL']);
rule('MY-01',2,1,'커밋 시 InnoDB 로그 정책 확인','flushAtCommit',a=>a.flushAtCommit!==1,
 '커밋별 flush 기준은 1입니다. 버전별 동작과 binlog 동기화 정책, 허용 유실량 및 I/O 지연을 함께 검토하세요.',['MySQL','MariaDB']);
rule('ORA-01',3,1,'FRA 할당량 90% 이상 사용','fraPct',a=>a.fraPct>=90,
 'FRA의 회수 가능한 공간과 보관 정책, 대기 DB의 적용 상태를 확인하세요. 사용률만으로 고갈을 단정할 수 없습니다.',['Oracle']);
rule('COR-01',0,0,'서비스 계정의 관리 권한과 감사 공백','appAdmin audit',a=>a.appAdmin&&!a.audit,
 '서비스 계정 권한을 검토하는 동안 감사 증적부터 확보하세요. 최소 권한 역할로 회귀 테스트 후 감사 로그가 남는지 재확인하세요.');
rule('COR-02',2,0,'백업 지연과 복제 지연 동시 발생','backupHours backupLimitHours lagSeconds lagLimitSeconds',
 a=>a.backupHours>a.backupLimitHours&&a.lagSeconds>a.lagLimitSeconds,
 '복구 경로 두 곳이 동시에 기준을 벗어났습니다. 최신 복원 가능 시점과 복제 위치를 확인한 뒤 전환 여부를 판단하세요.');
rule('COR-03',1,0,'백업 권한 미분리와 복구 훈련 지연','backupIsolated restoreDays',a=>!a.backupIsolated&&a.restoreDays>90,
 '백업 권한 경계를 확인하고 별도 환경에서 복구 가능성을 먼저 검증하세요.');
const numeric = new Set('failedLogins overduePatches backupHours backupLimitHours restoreDays lagSeconds lagLimitSeconds diskPct connectionsPct lockSeconds flushAtCommit fraPct'.split(' '));
const applies=(engine)=>rules.filter(r=>r.scope.includes(engine));
function validate(doc) {
  if(!Array.isArray(doc)||!doc.length||doc.length>100) throw Error('1~100개 자산을 JSON 배열로 입력하세요.');
  const ids=new Set();
  for (const a of doc) {
    if(!a||typeof a!=='object'||typeof a.id!=='string'||!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$/.test(a.id)||ids.has(a.id)||!engines.includes(a.engine))
      throw Error('자산 별칭의 형식, 중복 또는 DB 종류를 확인하세요.');
    ids.add(a.id);
    const allowed=new Set(['id','engine',...applies(a.engine).flatMap(r=>r.keys)]);
    for(const [k,v] of Object.entries(a)){
      if(!allowed.has(k)) throw Error('알 수 없는 필드가 있습니다. 예제와 DB 종류를 확인하고 민감정보를 제거하세요.');
      if(k==='id'||k==='engine'||v===null) continue;
      if(numeric.has(k)?(!Number.isFinite(v)||v<0||v>Number.MAX_SAFE_INTEGER||
          (k.endsWith('Pct')&&v>100)||(['overduePatches','failedLogins'].includes(k)&&!Number.isInteger(v))||
          (k==='flushAtCommit'&&![0,1,2,...(a.engine==='MariaDB'?[3]:[])].includes(v))):typeof v!=='boolean')
        throw Error(k+' 값의 형식 또는 범위가 잘못되었습니다.');
    }
  }
  return doc;
}
function audit(doc) {
  return validate(doc).flatMap(a=>applies(a.engine).map(r=>{
    const evidence=r.keys.map(k=>k+' = '+(a[k]??'미수집')).join('  ·  ');
    const level=r.keys.some(k=>a[k]==null)?4:r.test(a)?r.severity:3;
    return {asset:a.id,engine:a.engine,id:r.id,group:r.group,title:r.title,level,
      status:levels[level],evidence,advice:level===4?'누락된 근거를 보완한 뒤 다시 점검하세요.':level===3?'이 항목의 정책 위반 조건이 충족되지 않았습니다.':r.advice};
  })).sort((a,b)=>a.level-b.level);
}
function compare(before,after) {
  const key=r=>[r.asset,r.engine,r.id].join('/');
  const left=new Map(before.map(r=>[key(r),r])), right=new Map(after.map(r=>[key(r),r]));
  return [...new Set([...left.keys(),...right.keys()])].flatMap(k=>{
    const a=left.get(k),b=right.get(k);
    if(a&&b&&a.level===b.level)return [];
    const change=!a||!b||a.level===4||b.level===4?'비교 불가':b.level===3?'해결':'신규';
    return [{...(b||a),change,previous:a?.status??'대상 없음',current:b?.status??'대상 없음',before:a?.evidence??'-',after:b?.evidence??'-'}];
  });
}
if(typeof module!=='undefined') module.exports={rules,validate,audit,compare,levels,engines,applies};
