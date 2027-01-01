<?php
declare(strict_types=1);
const MAX_BODY = 524288;
const MAX_PROJECT = 300000;
const MODULES = ['headers','csp','cors','cache','infrastructure','tls','cookies','storage','har','api','graphql','openapi','urls','robots','sitemap','admin-routes','technology','dependencies','dom','websocket','soap','sse','oauth','references'];
const FORMATS = ['pdf'=>'application/pdf','html'=>'text/html; charset=utf-8','json'=>'application/json','md'=>'text/markdown; charset=utf-8','csv'=>'text/csv; charset=utf-8','txt'=>'text/plain; charset=utf-8'];
final class HttpError extends RuntimeException {
    public function __construct(public readonly int $status, string $message) { parent::__construct($message); }
}
function requireTrue(bool $ok, string $message='Invalid request.', int $status=400): void {
    if (!$ok) throw new HttpError($status,$message);
}
function jsonResponse(array $data, int $status=200): never {
    http_response_code($status); header('Content-Type: application/json; charset=utf-8');
    echo json_encode($data, JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE); exit;
}
function readBody(): array {
    $type=explode(';',$_SERVER['CONTENT_TYPE'] ?? '')[0];
    requireTrue(strtolower(trim($type))==='application/json','Use application/json.',415);
    requireTrue((int)($_SERVER['CONTENT_LENGTH'] ?? 0)<=MAX_BODY,'Request too large.',413);
    $raw=file_get_contents('php://input',false,null,0,MAX_BODY+1);
    requireTrue(is_string($raw) && strlen($raw)<=MAX_BODY,'Request too large.',413);
    $data=json_decode($raw,false,32,JSON_THROW_ON_ERROR);
    requireTrue(is_object($data));
    return (array)$data;
}
function encoded(mixed $v): string { return json_encode($v,JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES); }
function keyBytes(): string {
    requireTrue(extension_loaded('sodium'),'Sodium extension required.',503);
    $key=base64_decode((string)getenv('SECLENS_STORE_KEY'),true);
    requireTrue(is_string($key) && strlen($key)===SODIUM_CRYPTO_SECRETBOX_KEYBYTES,'Set a 32-byte base64 storage key.',503);
    return $key;
}
function seal(array $data): string {
    $key=keyBytes(); $n=random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
    $ct=sodium_crypto_secretbox(encoded($data),$n,$key); sodium_memzero($key);
    return base64_encode($n.$ct);
}
function unseal(string $data): array {
    requireTrue(strlen($data)<=MAX_BODY,'Encrypted payload too large.',413);
    $raw=base64_decode($data,true); $nlen=SODIUM_CRYPTO_SECRETBOX_NONCEBYTES;
    requireTrue(is_string($raw) && strlen($raw)>=$nlen+SODIUM_CRYPTO_SECRETBOX_MACBYTES,'Invalid encrypted payload.');
    $key=keyBytes();$plain=sodium_crypto_secretbox_open(substr($raw,$nlen),substr($raw,0,$nlen),$key);sodium_memzero($key);
    requireTrue(is_string($plain),'Backup key or ciphertext is invalid.');
    $v=json_decode($plain,true,32,JSON_THROW_ON_ERROR); requireTrue(is_array($v) && !array_is_list($v));
    return $v;
}
function db(): PDO {
    static $pdo=null;if ($pdo instanceof PDO) return $pdo;
    keyBytes();
    requireTrue(extension_loaded('pdo_sqlite'),'PDO SQLite extension required.',503);
    $dir=getenv('SECLENS_DATA_DIR') ?: dirname(__DIR__,2).'/var';
    if (!is_dir($dir)) { requireTrue(mkdir($dir,0700,true),'Cannot create data directory.',503); }
    $real=realpath($dir); $public=realpath(__DIR__);
    requireTrue(is_string($real) && is_string($public) && $real!==$public && !str_starts_with($real,$public.DIRECTORY_SEPARATOR),'Data directory must be outside web root.',503);
    $old=umask(0077);
    try { $pdo=new PDO('sqlite:'.$real.'/projects.sqlite',null,null,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION]); }
    finally { umask($old); }
    $pdo->exec('PRAGMA busy_timeout=5000');
    $pdo->exec('CREATE TABLE IF NOT EXISTS projects (id TEXT PRIMARY KEY, ciphertext TEXT NOT NULL)');
    return $pdo;
}
function projectId(mixed $id): string {
    requireTrue(is_string($id) && preg_match('/^[a-f0-9]{32}$/D',$id)===1,'Invalid project identifier.'); return $id;
}
function scopeList(mixed $input): array {
    requireTrue(is_array($input) && array_is_list($input) && count($input)<=20,'Scope must be a list of up to 20 exact HTTP(S) origins.');
    $out=[];
    foreach ($input as $v) {
        requireTrue(is_string($v) && strlen($v)<=250 && preg_match('~^https?://[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::[0-9]{1,5})?$~D',$v)===1,'Use exact lowercase HTTP(S) origins without paths or credentials.');
        $p=parse_url($v);requireTrue(is_array($p) && (!isset($p['port']) || ($p['port']>0 && $p['port']<=65535)),'Invalid scope port.');
        if (isset($p['port']) && (($p['scheme']==='http' && $p['port']===80)||($p['scheme']==='https' && $p['port']===443))) $v=$p['scheme'].'://'.$p['host'];
        $out[]=$v;
    }return array_values(array_unique($out));
}
function projectName(mixed $n): string {
    requireTrue(is_string($n) && strlen($n)>=1 && strlen($n)<=100 && preg_match('/[\x00-\x1f\x7f]/',$n)!==1,'Use a project name of 1-100 characters.');
    return $n;
}
function createProject(string $name,array $scope,array $snapshots=[]): array {
    $pdo=db(); requireTrue((int)$pdo->query('SELECT COUNT(*) FROM projects')->fetchColumn()<50,'Project limit reached.',409);
    $id=bin2hex(random_bytes(16));$p=['id'=>$id,'name'=>$name,'scope'=>$scope,'snapshots'=>$snapshots];
    requireTrue(count($snapshots)<=30 && strlen(encoded($p))<=MAX_PROJECT,'Project too large.',413);
    $s=$pdo->prepare('INSERT INTO projects(id,ciphertext) VALUES (?,?)');$s->execute([$id,seal($p)]); return $p;
}
function fetchProject(string $id): array {
    $s=db()->prepare('SELECT ciphertext FROM projects WHERE id=?');$s->execute([$id]);$v=$s->fetchColumn();
    requireTrue(is_string($v),'Project not found.',404);$p=unseal($v);requireTrue(($p['id'] ?? null)===$id,'Invalid project record.',500);return $p;
}
function summary(array $p): array {
    return ['id'=>$p['id'],'name'=>$p['name'],'scope'=>$p['scope'],'snapshot_count'=>count($p['snapshots'])];
}
function saveSnapshot(string $id,array $snapshot, array $expectedScope): array {
    $pdo=db();$pdo->exec('BEGIN IMMEDIATE');
    try {
        $p=fetchProject($id);requireTrue($p['scope']===$expectedScope,'Project scope changed; retry.',409);
        requireTrue(count($p['snapshots'])<30,'Snapshot limit reached.',409);
        $p['snapshots'][]=$snapshot;
        requireTrue(strlen(encoded($p))<=MAX_PROJECT,'Project storage limit reached.',413);
        $s=$pdo->prepare('UPDATE projects SET ciphertext=? WHERE id=?');$s->execute([seal($p),$id]);$pdo->exec('COMMIT');
        return summary($p);
    } catch (Throwable $e) { $pdo->exec('ROLLBACK');throw $e; }
}
function worker(array $input): array {
    $payload=encoded($input);requireTrue(strlen($payload)<=MAX_BODY,'Worker input too large.',413);
    $root=dirname(__DIR__,2).'/core';
    $python=getenv('SECLENS_PYTHON') ?: 'python3';
    $proc=proc_open([$python,'-B',$root.'/engine.py'],[['pipe','r'],['pipe','w'],['pipe','w']],$pipes,$root,['PATH'=>getenv('PATH') ?: '/usr/bin:/bin','PYTHONUTF8'=>'1'],['bypass_shell'=>true]);
    requireTrue(is_resource($proc),'Analysis worker unavailable.',503);
    $out='';$err=''; $deadline=microtime(true)+20;
    try {
        stream_set_blocking($pipes[0],false);$off=0;while ($off<strlen($payload)) { requireTrue(microtime(true)<$deadline,'Worker input time limit reached.',504);$n=fwrite($pipes[0],substr($payload,$off,8192));requireTrue(is_int($n),'Worker input failed.',503);$off+=$n;if ($n===0) usleep(10000); }
        fclose($pipes[0]);stream_set_blocking($pipes[1],false);stream_set_blocking($pipes[2],false);
        while (!feof($pipes[1]) || !feof($pipes[2])) {
            requireTrue(microtime(true)<$deadline,'Worker time limit reached.',504);
            $out.=stream_get_contents($pipes[1],16384);$err.=stream_get_contents($pipes[2],4096);
            requireTrue(strlen($out)<=3*1024*1024 && strlen($err)<=65536,'Worker output limit reached.',502);usleep(10000);
        }
    } finally {
        foreach ($pipes as $pipe) if (is_resource($pipe)) fclose($pipe);
        $status=proc_get_status($proc);if ($status['running']) proc_terminate($proc,9);proc_close($proc);
    }
    $parsed=json_decode($out,true,32,JSON_THROW_ON_ERROR);
    requireTrue(is_array($parsed) && ($parsed['ok'] ?? false)===true && is_array($parsed['data'] ?? null),'Artifact analysis or report generation failed.',422);
    return $parsed['data'];
}
function sendDownload(string $data,string $ext,string $media): never {
    header('Content-Type: '.$media);header('Content-Disposition: attachment; filename="seclens-report.'.$ext.'"');
    header('Content-Length: '.strlen($data));echo $data;exit;
}
header("X-Content-Type-Options: nosniff");
header("Referrer-Policy: no-referrer");
header("X-Frame-Options: DENY");
header("Cache-Control: no-store");
header("Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
try {
    $host=strtolower($_SERVER['HTTP_HOST'] ?? '');
    requireTrue(preg_match('~^(?:localhost|127\.0\.0\.1|\[::1\])(?::[0-9]{1,5})?$~D',$host)===1 && in_array($_SERVER['REMOTE_ADDR'] ?? '', ['127.0.0.1','::1'],true),'Local access only.',403);
    $origin=$_SERVER['HTTP_ORIGIN'] ?? null;
    requireTrue($origin===null || $origin==='http://'.$host,'Origin not allowed.',403);
    $method=$_SERVER['REQUEST_METHOD'] ?? 'GET';$path=parse_url($_SERVER['REQUEST_URI'] ?? '/',PHP_URL_PATH);
    $files=['/'=>'index.html','/app.js'=>'app.js','/jwt.js'=>'jwt.js','/sdk.js'=>'sdk.js','/style.css'=>'style.css'];
    if ($method==='GET' && isset($files[$path])) {
        $file=$files[$path];$ext=pathinfo($file,PATHINFO_EXTENSION);
        header('Content-Type: '.['html'=>'text/html; charset=utf-8','js'=>'text/javascript; charset=utf-8','css'=>'text/css; charset=utf-8'][$ext]);readfile(__DIR__.'/'.$file);exit;
    }
    if ($method==='GET' && $path==='/api/v1/health') jsonResponse(['ok'=>true,'mode'=>'local-only','schema_version'=>1]);
    $expected=(string)getenv('SECLENS_API_TOKEN');requireTrue(strlen($expected)>=32,'Configure a random API token.',503);
    $header=$_SERVER['HTTP_AUTHORIZATION'] ?? '';requireTrue(str_starts_with($header,'Bearer ') && hash_equals($expected,substr($header,7)),'Authentication required.',401);
    if ($method==='GET' && $path==='/api/v1/modules') jsonResponse(['modules'=>MODULES,'formats'=>array_keys(FORMATS)]);
    if ($method==='POST' && $path==='/api/v1/analyze') {
        $req=readBody();requireTrue(($req['schema_version']??null)===1 && ($req['authorized']??null)===true && in_array($req['module']??null,MODULES,true) && is_object($req['data']??null),'Invalid analysis request.');
        $payload=['schema_version'=>1,'authorized'=>true,'module'=>$req['module'],'data'=>$req['data']];
        $project=null;if (isset($req['project_id'])) {$project=fetchProject(projectId($req['project_id']));$payload['scope']=$project['scope'];}
        $result=worker($payload);$out=['analysis'=>$result];
        if ($project!==null) $out['project']=saveSnapshot($project['id'],$result,$project['scope']);
        jsonResponse($out);
    }
    if ($method==='POST' && $path==='/api/v1/projects') {
        $r=readBody();requireTrue(($r['authorized']??false)===true,'Confirm ownership or permission.');
        jsonResponse(['project'=>summary(createProject(projectName($r['name']??null),scopeList($r['scope']??[])))],201);
    }
    if ($method==='GET' && $path==='/api/v1/projects') {
        $rows=db()->query('SELECT ciphertext FROM projects LIMIT 50')->fetchAll(PDO::FETCH_COLUMN);
        jsonResponse(['projects'=>array_map(fn($x)=>summary(unseal($x)),$rows)]);
    }
    if ($method==='POST' && $path==='/api/v1/projects/restore') {
        $r=readBody();requireTrue(($r['authorized']??false)===true,'Confirm permission to restore this backup.');
        requireTrue(is_string($r['backup']??null),'Expected encrypted backup.');$b=unseal($r['backup']);
        requireTrue(($b['kind']??null)==='seclens-project-v1' && is_array($b['project']??null),'Invalid backup.');
        $p=$b['project'];$snapshots=$p['snapshots']??null;
        requireTrue(is_array($snapshots)&&array_is_list($snapshots)&&count($snapshots)<=30,'Invalid snapshots.');
        foreach ($snapshots as $s) requireTrue(is_array($s)&&($s['schema_version']??null)===1&&in_array($s['module']??null,MODULES,true)&&is_array($s['result']??null),'Invalid snapshot.');
        jsonResponse(['project'=>summary(createProject(projectName($p['name']??null),scopeList($p['scope']??[]),$snapshots))],201);
    }
    if (is_string($path)&&preg_match('~^/api/v1/projects/([a-f0-9]{32})(?:/(report|backup|compare))?$~D',$path,$match)===1) {
        $id=projectId($match[1]);$p=fetchProject($id);$action=$match[2]??'';
        if ($method==='GET'&&$action==='') jsonResponse(['project'=>$p]);
        if ($method==='DELETE'&&$action==='') { $s=db()->prepare('DELETE FROM projects WHERE id=?');$s->execute([$id]);jsonResponse(['deleted'=>true]); }
        if ($method==='GET'&&$action==='backup') jsonResponse(['backup'=>seal(['kind'=>'seclens-project-v1','project'=>$p])]);
        if ($method==='POST'&&$action==='compare') {
            $r=readBody();$a=$r['before']??null;$b=$r['after']??null;
            requireTrue(is_int($a)&&is_int($b)&&isset($p['snapshots'][$a],$p['snapshots'][$b]),'Invalid snapshot indexes.');
            jsonResponse(['comparison'=>worker(['action'=>'compare','before'=>$p['snapshots'][$a],'after'=>$p['snapshots'][$b]])]);
        }
        if ($method==='GET'&&$action==='report') {
            $format=$_GET['format']??'pdf';$module=$_GET['module']??'all';
            requireTrue(is_string($format)&&isset(FORMATS[$format])&&is_string($module)&&($module==='all'||in_array($module,MODULES,true)),'Unsupported report selection.');
            $result=worker(['action'=>'report','format'=>$format,'module'=>$module,'project'=>['name'=>$p['name']],'snapshots'=>$p['snapshots']]);
            $decoded=base64_decode($result['bytes_base64']??'',true);requireTrue(is_string($decoded)&&strlen($decoded)>0,'Report rendering failed.',502);
            sendDownload($decoded,$format,FORMATS[$format]);
        }
    }
    throw new HttpError(404,'Not found.');
} catch (HttpError $e) {jsonResponse(['error'=>$e->getMessage()],$e->status);}
catch (JsonException $e) {jsonResponse(['error'=>'Invalid JSON or worker response.'],400);}
catch (Throwable $e) {jsonResponse(['error'=>'Local service error. Check configuration.'],500);}
