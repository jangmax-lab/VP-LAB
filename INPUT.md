# 비식별 스냅샷 작성

승인된 모니터링·감사 결과에서 같은 시각과 범위의 값을 옮깁니다. 하나의 JSON 배열에 1~100개 자산을 넣습니다. UTF-8 기준 512 KiB 이내여야 합니다. 자산 별칭과 DB 종류만 필수입니다. 나머지 값은 확인할 수 없을 때 생략하거나 null로 둡니다. 예제에 있는 정상값을 실제 측정값처럼 사용하지 마세요.

```json
[{"id":"db-a","engine":"PostgreSQL","fsync":true,"appAdmin":true,"audit":false}]
```

- id는 영문 또는 숫자로 시작하는 고유 별칭입니다. 영숫자, 밑줄, 하이픈만 32자까지 허용합니다. 같은 별칭과 DB 종류로 두 파일의 자산을 연결합니다. 서로 다른 자산에 별칭을 재사용하지 마세요.
- engine은 PostgreSQL, MySQL, MariaDB, Oracle 중 하나입니다. 대소문자를 구분합니다.
- JSON 키는 한 번씩만 쓰세요. 중복 키는 JSON.parse에서 마지막 값만 남습니다. 알 수 없는 키, 범위를 벗어난 값, 다른 엔진의 전용 필드는 거부합니다.
- 원본 로그, 계정명, 실제 호스트명, SQL 본문, 접속 문자열을 넣지 마세요. 입력과 결과는 비공개 경로에 보관하세요.

## 지표 정의

| 필드 | 값과 의미 |
| --- | --- |
| appAdmin | 업무 서비스 계정 중 상시 관리자 권한을 가진 계정이 하나 이상이면 true. 상속된 유효 권한 포함 |
| tlsRequired | 원격 DB 연결 경로 전체에서 TLS를 강제하면 true |
| audit | 관리자 작업을 감사하고 증적을 남기면 true |
| adminMfa | 관리자 접근 경로 전체에 MFA가 적용되면 true |
| hostLogging | 호스트 보안 로그 수집이 정상이면 true |
| backupIsolated | 운영 계정과 백업 관리 권한이 분리돼 있으면 true |
| failedLogins | 최근 15분간 실패한 로그인 건수. 0 이상 정수 |
| overduePatches | 담당자가 공급사 권고와 백포트를 대조해 확인한 기한 초과 보안 패치 수. 0 이상 정수 |
| backupHours, backupLimitHours | 최근 성공 백업 경과 시간과 정책상 허용 시간. 단위는 시간. RPO와 구분 |
| restoreDays | 마지막 복원 검증 이후 경과 일수 |
| lagSeconds, lagLimitSeconds | 모니터링에서 확인한 복제 지연과 허용치. 초 단위. 중지나 계측 불가를 0으로 입력하지 않음 |
| diskPct, connectionsPct | 대상 볼륨 사용률, 현재 연결 수를 연결 한도로 나눈 백분율. 0~100 |
| lockSeconds | 현재 가장 오래 기다린 잠금 대기 시간. 초 단위 |
| fsync, autovacuum | PostgreSQL 전역 설정. on이면 true |
| flushAtCommit | MySQL 또는 MariaDB의 전역 innodb_flush_log_at_trx_commit 숫자. 0, 1, 2 및 MariaDB에서 지원 시 3 |
| fraPct | Oracle FRA 할당량 대비 사용률. 0~100. 회수 가능 용량은 별도 검토 |

## 일부 운영 지표를 가져오는 읽기 전용 SQL

권한이 있는 DB에서 해당 엔진의 SELECT 하나만 확인합니다. 출력 셀의 JSON 배열만 파일에 저장하세요. 이 예시는 전체 감사에 필요한 항목 중 일부만 제공합니다. 원격 접속이나 권한 부여를 수행하지 않습니다. 쿼리는 실DB에서 검증하지 않았으므로 먼저 테스트 환경에서 확인하세요.

### PostgreSQL 14 이상

```sql
SELECT json_build_array(json_build_object(
  'id','db-pg','engine','PostgreSQL',
  'fsync',current_setting('fsync')::boolean,
  'autovacuum',current_setting('autovacuum')::boolean
));
```

### MySQL 8.0 / 8.4

```sql
SELECT JSON_ARRAY(JSON_OBJECT('id','db-my','engine','MySQL',
  'flushAtCommit', CAST(@@GLOBAL.innodb_flush_log_at_trx_commit AS UNSIGNED)));
```

### MariaDB 10.6 이상

```sql
SELECT JSON_ARRAY(JSON_OBJECT('id','db-ma','engine','MariaDB',
  'flushAtCommit', CAST(@@GLOBAL.innodb_flush_log_at_trx_commit AS UNSIGNED)));
```

### Oracle 19c

해당 뷰 조회 권한과 올바른 컨테이너가 필요합니다. FRA 미사용 또는 할당량 0은 미확인으로 둡니다. 사용량이 할당량을 초과한 경우 별도로 즉시 확인하세요.

```sql
SELECT JSON_ARRAY(JSON_OBJECT(
  'id' VALUE 'db-ora', 'engine' VALUE 'Oracle',
  'fraPct' VALUE ROUND(100 * space_used / NULLIF(space_limit, 0), 3)
)) AS snapshot
FROM v$recovery_file_dest;
```

## 참고 문서

- [OWASP Database Security](https://cheatsheetseries.owasp.org/cheatsheets/Database_Security_Cheat_Sheet.html)
- [PostgreSQL WAL](https://www.postgresql.org/docs/current/runtime-config-wal.html)
- [MySQL InnoDB](https://dev.mysql.com/doc/refman/8.4/en/innodb-parameters.html)
- [MariaDB InnoDB](https://mariadb.com/docs/server/server-usage/storage-engines/innodb/innodb-system-variables)
- [Oracle V$RECOVERY_FILE_DEST](https://docs.oracle.com/en/database/oracle/oracle-database/19/refrn/V-RECOVERY_FILE_DEST.html)
