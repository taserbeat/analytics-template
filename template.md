# Azure Front Door WAF ログ分析 KQL集

## 1. 概要

Azure Front Door WAF のログを Azure Log Analytics で分析するための KQL 集。

### 対象環境

- Azure Front Door Standard / Premium
- Azure Log Analytics
- ログ形式：AzureDiagnostics

### 対象ログ

| Category                           | 用途                          |
| ---------------------------------- | ----------------------------- |
| FrontDoorAccessLog                 | 全アクセスの分析              |
| FrontDoorWebApplicationFirewallLog | WAFによる検知・ブロックの分析 |

### 主な分析項目

1. 全体アクセス傾向
2. IPアドレス分析
3. URL分析
4. User-Agent・HTTPメソッド分析
5. HTTPレスポンス分析
6. WAF分析
7. アクセスログとWAFログの関連分析
8. 時系列の異常検知

> 注意：以下のKQLは AzureDiagnostics の標準的な列名を想定したサンプルです。実際の環境のスキーマに応じて列名や型を調整してください。

---

# 2. 全体傾向の分析

## 2-1. 時間別リクエスト数

時間単位でリクエスト数を集計する。

```kusto
AzureDiagnostics
| where TimeGenerated >= ago(7d)
| where Category == "FrontDoorAccessLog"
| summarize RequestCount = count()
    by bin(TimeGenerated, 1h)
| render timechart
```

用途：

- アクセス数の急増・急減
- 特定時間帯のアクセス集中
- 通常時と異なるアクセスパターンの発見

5分単位で確認する場合は `1h` を `5m` に変更する。

## 2-2. 日別リクエスト数と前日比

日ごとのリクエスト数と前日からの変化率を算出する。

```kusto
let Daily =
    AzureDiagnostics
    | where TimeGenerated >= ago(31d)
    | where Category == "FrontDoorAccessLog"
    | summarize RequestCount = count()
        by Day = startofday(TimeGenerated);

Daily
| sort by Day asc
| serialize
| extend PreviousCount = prev(RequestCount)
| extend ChangeRate = iff(
    PreviousCount > 0,
    round(
        100.0 * (RequestCount - PreviousCount)
        / PreviousCount, 2
    ),
    real(null)
)
| project Day, RequestCount,
          PreviousCount, ChangeRate
| order by Day desc
```

用途：

- 日ごとのアクセス増減
- 週次・月次レポート
- アクセス傾向の変化

## 2-3. 時間別ユニークIP数

時間ごとのアクセス数とユニークIP数を集計する。

```kusto
AzureDiagnostics
| where TimeGenerated >= ago(7d)
| where Category == "FrontDoorAccessLog"
| summarize
    RequestCount = count(),
    UniqueIPCount = dcount(clientIp_s)
    by bin(TimeGenerated, 1h)
| render timechart
```

用途：

- 大量のIPからのアクセス増加
- 少数IPへのアクセス集中
- 分散型アクセスの兆候

---

# 3. IPアドレスに関する分析

## 3-1. アクセス数の多いIPランキング

アクセス数の多いIPをランキング形式で抽出する。

```kusto
AzureDiagnostics
| where TimeGenerated >= ago(24h)
| where Category == "FrontDoorAccessLog"
| summarize
    RequestCount = count(),
    UrlCount = dcount(requestUri_s),
    ErrorCount = countif(
        toint(httpStatusCode_s) >= 400
    )
    by ClientIP = clientIp_s
| order by RequestCount desc
| take 50
```

用途：

- 大量アクセスしているIPの特定
- 特定IPによるURL探索
- エラーを大量発生させているIPの特定

## 3-2. 5分間に大量アクセスしたIP

5分間に大量のリクエストを送信したIPを抽出する。

```kusto
AzureDiagnostics
| where TimeGenerated >= ago(24h)
| where Category == "FrontDoorAccessLog"
| summarize
    RequestCount = count(),
    UrlCount = dcount(requestUri_s),
    ErrorCount = countif(
        toint(httpStatusCode_s) >= 400
    )
    by ClientIP = clientIp_s,
       bin(TimeGenerated, 5m)
| where RequestCount >= 100
| order by RequestCount desc
```

用途：

- DoS攻撃の兆候
- Botによる大量アクセス
- 特定APIへの連続アクセス

※100件は初期設定例。通常時のアクセス量に応じて調整する。

## 3-3. IPごとのアクセス先の分布

多数のURLへアクセスしているIPを抽出する。

```kusto
AzureDiagnostics
| where TimeGenerated >= ago(24h)
| where Category == "FrontDoorAccessLog"
| extend Path =
    tostring(parseurl(requestUri_s).Path)
| summarize
    RequestCount = count(),
    UniqueUrlCount = dcount(Path),
    UniqueMethodCount = dcount(httpMethod_s),
    ErrorCount = countif(
        toint(httpStatusCode_s) >= 400
    )
    by ClientIP = clientIp_s
| where UniqueUrlCount >= 20
| order by UniqueUrlCount desc
```

用途：

- 多数のURLを探索するスキャン行為
- 脆弱性調査を目的としたアクセス
- 通常のユーザーとは異なるアクセスパターン

---

# 4. URL・アクセス先に関する分析

## 4-1. URL別のアクセス数ランキング

アクセス数の多いURLをランキング形式で抽出する。

```kusto
AzureDiagnostics
| where TimeGenerated >= ago(7d)
| where Category == "FrontDoorAccessLog"
| extend Path =
    tostring(parseurl(requestUri_s).Path)
| summarize
    RequestCount = count(),
    UniqueIPCount = dcount(clientIp_s)
    by Path
| order by RequestCount desc
| take 50
```

用途：

- アクセスが集中しているAPIの把握
- 攻撃対象になっているURLの発見
- 通常時とのアクセス先の変化

## 4-2. URL別のエラー率

URLごとのエラー件数とエラー率を算出する。

```kusto
AzureDiagnostics
| where TimeGenerated >= ago(7d)
| where Category == "FrontDoorAccessLog"
| extend Path =
    tostring(parseurl(requestUri_s).Path)
| summarize
    Total = count(),
    ErrorCount = countif(
        toint(httpStatusCode_s) >= 400
    ),
    Error403 = countif(
        toint(httpStatusCode_s) == 403
    ),
    Error404 = countif(
        toint(httpStatusCode_s) == 404
    )
    by Path
| where Total >= 20
| extend ErrorRate =
    round(100.0 * ErrorCount / Total, 2)
| order by ErrorRate desc
| take 50
```

用途：

- 特定APIに対する異常なリクエスト
- 存在しないURLへのアクセス
- 認証・認可エラーの増加

## 4-3. 不審なパスへのアクセス

脆弱性スキャンなどでよく利用されるパスへのアクセスを抽出する。

```kusto
AzureDiagnostics
| where TimeGenerated >= ago(7d)
| where Category == "FrontDoorAccessLog"
| extend Path =
    tolower(tostring(parseurl(requestUri_s).Path))
| where Path has_any (
    "/.env",
    "/wp-admin",
    "/wp-login.php",
    "/phpmyadmin",
    "/admin",
    "/config.php",
    "/.git"
)
| summarize
    RequestCount = count(),
    UniqueIPCount = dcount(clientIp_s)
    by Path
| order by RequestCount desc
```

用途：

- 脆弱性スキャンの検知
- 自社サービスに存在しないパスへの探索
- 外部からの攻撃試行の把握

※対象パスは自社サービスの構成に合わせて追加する。

---

# 5. User-Agent・HTTPメソッドに関する分析

## 5-1. User-Agent別のアクセス数

User-Agentごとのアクセス数を集計する。

```kusto
AzureDiagnostics
| where TimeGenerated >= ago(7d)
| where Category == "FrontDoorAccessLog"
| summarize
    RequestCount = count(),
    UniqueIPCount = dcount(clientIp_s),
    ErrorCount = countif(
        toint(httpStatusCode_s) >= 400
    )
    by UserAgent = userAgent_s
| order by RequestCount desc
| take 50
```

用途：

- 特定Botのアクセス増加
- Python、curlなどのツールによるアクセス
- 不審なUser-Agentの発見

※User-Agentは偽装できるため、単独で攻撃判定しない。

## 5-2. HTTPメソッド別のアクセス数

GET、POST、PUT、DELETEなどのメソッドごとのアクセス数を集計する。

```kusto
AzureDiagnostics
| where TimeGenerated >= ago(7d)
| where Category == "FrontDoorAccessLog"
| summarize
    RequestCount = count(),
    UniqueIPCount = dcount(clientIp_s)
    by HttpMethod = httpMethod_s
| order by RequestCount desc
```

用途：

- DELETE、PUT、PATCHなどの不自然な増加
- 通常使わないHTTPメソッドの発見
- APIに対する不審なアクセス

---

# 6. HTTPレスポンスに関する分析

## 6-1. ステータスコードの時間別推移

HTTPステータスコード別のリクエスト数を時間単位で集計する。

```kusto
AzureDiagnostics
| where TimeGenerated >= ago(7d)
| where Category == "FrontDoorAccessLog"
| summarize
    RequestCount = count()
    by StatusCode = toint(httpStatusCode_s),
       bin(TimeGenerated, 1h)
| render timechart
```

用途：

- 403の増加
- 404の増加
- 500系エラーの増加
- 攻撃発生時のレスポンス傾向の確認

## 6-2. エラーが多いIPのランキング

IPごとのエラー件数とエラー率を集計する。

```kusto
AzureDiagnostics
| where TimeGenerated >= ago(24h)
| where Category == "FrontDoorAccessLog"
| extend StatusCode = toint(httpStatusCode_s)
| summarize
    Total = count(),
    ErrorCount = countif(StatusCode >= 400),
    Error403 = countif(StatusCode == 403),
    Error404 = countif(StatusCode == 404),
    Error429 = countif(StatusCode == 429)
    by ClientIP = clientIp_s
| where ErrorCount >= 10
| extend ErrorRate =
    round(100.0 * ErrorCount / Total, 2)
| order by ErrorCount desc
| take 50
```

用途：

- 不正なURLを繰り返し探索するIP
- 認証・認可エラーを大量に発生させるIP
- レート制限に到達しているIP

※403はWAF以外にアプリケーション側の認可処理でも発生するため、WAFログと合わせて調査する。

---

# 7. WAFに関する分析

## 7-1. WAFルール別の検知数ランキング

WAFルールごとの検知数を集計する。

```kusto
AzureDiagnostics
| where TimeGenerated >= ago(7d)
| where Category ==
    "FrontDoorWebApplicationFirewallLog"
| summarize
    MatchCount = count(),
    UniqueIPCount = dcount(clientIP_s),
    UniqueRequestCount =
        dcount(trackingReference_s)
    by RuleName = ruleName_s,
       Action = action_s
| order by MatchCount desc
```

用途：

- どの攻撃パターンが多いか
- どのWAFルールが頻繁に検知しているか
- BlockとLogの違い
- 誤検知の可能性があるルールの発見

## 7-2. WAFにブロックされたIPランキング

WAFによってブロックされたIPをランキング形式で抽出する。

```kusto
AzureDiagnostics
| where TimeGenerated >= ago(7d)
| where Category ==
    "FrontDoorWebApplicationFirewallLog"
| where action_s =~ "Block"
| summarize
    BlockCount = count(),
    RuleCount = dcount(ruleName_s),
    UrlCount = dcount(requestUri_s),
    UniqueRequestCount =
        dcount(trackingReference_s)
    by ClientIP = clientIP_s
| order by BlockCount desc
| take 50
```

用途：

- 攻撃試行が多いIPの特定
- 複数種類の攻撃を試しているIPの特定
- 繰り返しブロックされているIPの特定

## 7-3. WAFルール別の時間推移

WAFルールごとの検知数を時間単位で集計する。

```kusto
AzureDiagnostics
| where TimeGenerated >= ago(7d)
| where Category ==
    "FrontDoorWebApplicationFirewallLog"
| summarize
    MatchCount = count()
    by RuleName = ruleName_s,
       bin(TimeGenerated, 1h)
| render timechart
```

用途：

- 特定の攻撃パターンの急増
- 攻撃の発生時間帯
- 特定ルールの継続的な検知

## 7-4. WAFログの検知内容を詳細調査

WAFルールに一致した内容を詳細に確認する。

```kusto
AzureDiagnostics
| where TimeGenerated >= ago(24h)
| where Category ==
    "FrontDoorWebApplicationFirewallLog"
| project
    TimeGenerated,
    ClientIP = clientIP_s,
    SocketIP = socketIP_s,
    RequestUri = requestUri_s,
    RuleName = ruleName_s,
    Action = action_s,
    MatchVariable = matchVariableName_s,
    MatchValue = matchVariableValue_s,
    Message = details_msg_s,
    TrackingReference = trackingReference_s
| order by TimeGenerated desc
| take 100
```

用途：

- どのパラメータが検知されたか
- どのような値がルールに一致したか
- 攻撃内容の調査

※MatchValueには個人情報や機密情報が含まれる可能性があるため、閲覧権限や取り扱いに注意する。

---

# 8. アクセスログとWAFログの関連分析

## 8-1. WAF検知とアクセスログの突き合わせ

TrackingReferenceを利用して、WAFログとアクセスログを関連付ける。

```kusto
let Waf =
    AzureDiagnostics
    | where TimeGenerated >= ago(24h)
    | where Category ==
        "FrontDoorWebApplicationFirewallLog"
    | summarize
        WafRules = make_set(ruleName_s),
        WafActions = make_set(action_s),
        WafCount = count()
        by TrackingReference = trackingReference_s;

let Access =
    AzureDiagnostics
    | where TimeGenerated >= ago(24h)
    | where Category == "FrontDoorAccessLog"
    | project
        TrackingReference = trackingReference_s,
        ClientIP = clientIp_s,
        RequestUri = requestUri_s,
        HttpMethod = httpMethod_s,
        StatusCode = httpStatusCode_s,
        UserAgent = userAgent_s;

Waf
| join kind=leftouter Access
    on TrackingReference
| project
    ClientIP,
    RequestUri,
    HttpMethod,
    StatusCode,
    UserAgent,
    WafRules,
    WafActions,
    WafCount
| order by WafCount desc
```

用途：

- WAFで検知されたリクエストの詳細確認
- 攻撃対象URLの特定
- Blockされたリクエストの追跡
- WAFルールとHTTPレスポンスの関連分析

※1リクエストが複数のWAFルールに一致する場合があるため、結合後の行数を総リクエスト数として扱わない。

---

# 9. 時系列の異常検知

## 9-1. 時系列分析による異常アクセス検知

`series_decompose_anomalies()` を使用し、通常時のアクセス傾向から外れた値を検出する。

```kusto
let StartTime = ago(14d);
AzureDiagnostics
| where TimeGenerated >= StartTime
| where Category == "FrontDoorAccessLog"
| make-series
    RequestCount = count() default=0
    on TimeGenerated
    from StartTime to now()
    step 1h
| extend (
    AnomalyFlag,
    AnomalyScore,
    Baseline
) = series_decompose_anomalies(
    RequestCount,
    1.5,
    -1,
    "linefit"
)
| mv-expand
    TimeGenerated to typeof(datetime),
    RequestCount to typeof(long),
    AnomalyFlag to typeof(long),
    AnomalyScore to typeof(double),
    Baseline to typeof(double)
| where AnomalyFlag != 0
| project
    TimeGenerated,
    RequestCount,
    Baseline = round(Baseline, 1),
    AnomalyScore,
    AnomalyFlag
| order by TimeGenerated desc
```

用途：

- 通常時よりアクセス数が多い時間帯
- 通常時よりアクセス数が少ない時間帯
- 急激なアクセス変動の発見

AnomalyFlag：

- 正の値：予測より大きい異常
- 負の値：予測より小さい異常
- 0：異常なし

※曜日や時間帯の季節性が十分に考慮されるとは限らないため、必要に応じて曜日・時間帯別の比較と組み合わせる。

---

# 10. 分析時の注意事項

## 10-1. ログの種類を区別する

Access Log：

- 全リクエストの分析に使用する。
- 総リクエスト数、IP、URL、ステータスコードなどを分析する。

WAF Log：

- WAFルールに一致したイベントの分析に使用する。
- 攻撃パターン、WAFルール、Block状況などを分析する。

WAFログの件数は全リクエスト数ではない。

## 10-2. IPアドレスの扱い

- 同じIPから複数のユーザーがアクセスする可能性がある。
- NATやプロキシ経由のアクセスに注意する。
- IPv4とIPv6の両方を考慮する。
- IPアドレスだけで攻撃と判断しない。

## 10-3. User-Agentの扱い

- User-Agentは偽装可能。
- User-AgentだけでBotや攻撃と判断しない。
- IP、URL、アクセス頻度などと組み合わせて分析する。

## 10-4. エラーレスポンスの扱い

- 403：アクセス拒否・認証認可エラーなど
- 404：存在しないURLへのアクセスなど
- 429：レート制限
- 500：サーバー内部エラー
- 502 / 503：オリジンやサービスの障害など

エラーの増加だけで攻撃と判断しない。

## 10-5. 異常検知の扱い

単一指標だけで攻撃と判断しない。

以下のような複数条件を組み合わせて調査する。

- リクエスト数が急増
- 特定IPへのアクセス集中
- 404エラーの増加
- 不審なURLへのアクセス
- WAFルールへの一致

---

# 11. おすすめの運用・分析構成

Azure Monitor Workbooksに以下の5画面を作成する。

| 画面     | 主な分析内容                                          |
| -------- | ----------------------------------------------------- |
| 全体状況 | 総リクエスト数、エラー率、ユニークIP数、WAFブロック数 |
| IP分析   | アクセス数上位IP、短時間アクセス集中、新規IP          |
| URL分析  | アクセス数上位URL、URL別エラー率、不審なURL           |
| WAF分析  | WAFルール別検知数、ブロック数、攻撃元IP               |
| 異常検知 | 過去との比較、異常アクセス、異常IP、異常URL           |

## 最初に実装するおすすめのKQL

| No. | 分析内容                | 対応するKQL |
| --- | ----------------------- | ----------- |
| 1   | 時間別リクエスト数      | 2-1         |
| 2   | 5分間の大量アクセスIP   | 3-2         |
| 3   | URL別エラー率           | 4-2         |
| 4   | WAFルール別検知数       | 7-1         |
| 5   | WAFブロックIPランキング | 7-2         |
| 6   | 時系列の異常検知        | 9-1         |

まずはこの6種類を定期的に確認する仕組みを作り、通常時の傾向を把握してからAzure Monitorのアラート条件を設定する。

---

# 12. 参考資料

- [Azure Front Doorの監視](https://learn.microsoft.com/ja-jp/azure/frontdoor/monitor-front-door)
- [Azure Front Doorの診断ログ](https://learn.microsoft.com/ja-jp/azure/frontdoor/standard-premium/monitor-front-door)
- [Azure Front Door WAF Insights](https://learn.microsoft.com/ja-jp/azure/web-application-firewall/afds/waf-front-door-monitor)
- [Kusto Query Language（KQL）リファレンス](https://learn.microsoft.com/ja-jp/kusto/query/)
- [series_decompose_anomalies()](https://learn.microsoft.com/ja-jp/kusto/query/series-decompose-anomalies-function)

---

以上。
