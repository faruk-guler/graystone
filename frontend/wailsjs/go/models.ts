export namespace main {
	
	export class ConnectResult {
	    sid?: string;
	    error?: string;
	    kind?: string;
	    addr?: string;
	    fingerprint?: string;
	    keyType?: string;
	
	    static createFrom(source: any = {}) {
	        return new ConnectResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.sid = source["sid"];
	        this.error = source["error"];
	        this.kind = source["kind"];
	        this.addr = source["addr"];
	        this.fingerprint = source["fingerprint"];
	        this.keyType = source["keyType"];
	    }
	}
	export class FileContent {
	    path: string;
	    content: string;
	    size: number;
	    readOnly: string;
	    eol: string;
	    rev: string;
	
	    static createFrom(source: any = {}) {
	        return new FileContent(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.path = source["path"];
	        this.content = source["content"];
	        this.size = source["size"];
	        this.readOnly = source["readOnly"];
	        this.eol = source["eol"];
	        this.rev = source["rev"];
	    }
	}
	export class FileEntry {
	    name: string;
	    path: string;
	    isDir: boolean;
	    link: boolean;
	    size: number;
	    owner: string;
	    group: string;
	    mode: string;
	    perm: string;
	    mtime: string;
	
	    static createFrom(source: any = {}) {
	        return new FileEntry(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.path = source["path"];
	        this.isDir = source["isDir"];
	        this.link = source["link"];
	        this.size = source["size"];
	        this.owner = source["owner"];
	        this.group = source["group"];
	        this.mode = source["mode"];
	        this.perm = source["perm"];
	        this.mtime = source["mtime"];
	    }
	}
	export class ImportResult {
	    imported: number;
	    known: number;
	    rejected: string[];
	
	    static createFrom(source: any = {}) {
	        return new ImportResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.imported = source["imported"];
	        this.known = source["known"];
	        this.rejected = source["rejected"];
	    }
	}
	export class ProfileInfo {
	    id: string;
	    name: string;
	    host: string;
	    port: number;
	    user: string;
	    auth: string;
	    keyPath: string;
	    jump: string;
	    route: string;
	
	    static createFrom(source: any = {}) {
	        return new ProfileInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.host = source["host"];
	        this.port = source["port"];
	        this.user = source["user"];
	        this.auth = source["auth"];
	        this.keyPath = source["keyPath"];
	        this.jump = source["jump"];
	        this.route = source["route"];
	    }
	}
	export class ProxySettings {
	    kind: string;
	    host: string;
	    port: number;
	    user: string;
	    hasPassword: boolean;
	    problem?: string;
	
	    static createFrom(source: any = {}) {
	        return new ProxySettings(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.kind = source["kind"];
	        this.host = source["host"];
	        this.port = source["port"];
	        this.user = source["user"];
	        this.hasPassword = source["hasPassword"];
	        this.problem = source["problem"];
	    }
	}
	export class QueueItem {
	    id: number;
	    name: string;
	    direction: string;
	    status: string;
	    progress: number;
	    speed: string;
	    eta: string;
	    transferred: string;
	    total: string;
	    error: string;
	    batch: number;
	    batchLabel: string;
	
	    static createFrom(source: any = {}) {
	        return new QueueItem(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.direction = source["direction"];
	        this.status = source["status"];
	        this.progress = source["progress"];
	        this.speed = source["speed"];
	        this.eta = source["eta"];
	        this.transferred = source["transferred"];
	        this.total = source["total"];
	        this.error = source["error"];
	        this.batch = source["batch"];
	        this.batchLabel = source["batchLabel"];
	    }
	}
	export class SaveResult {
	    conflict: boolean;
	    rev: string;
	
	    static createFrom(source: any = {}) {
	        return new SaveResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.conflict = source["conflict"];
	        this.rev = source["rev"];
	    }
	}
	export class SessionInfo {
	    id: string;
	    name: string;
	    host: string;
	    user: string;
	    state: string;
	    filesPath: string;
	
	    static createFrom(source: any = {}) {
	        return new SessionInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.host = source["host"];
	        this.user = source["user"];
	        this.state = source["state"];
	        this.filesPath = source["filesPath"];
	    }
	}
	export class Target {
	    host: string;
	    port: number;
	    user: string;
	    auth: string;
	    keyPath: string;
	    jump: string;
	
	    static createFrom(source: any = {}) {
	        return new Target(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.host = source["host"];
	        this.port = source["port"];
	        this.user = source["user"];
	        this.auth = source["auth"];
	        this.keyPath = source["keyPath"];
	        this.jump = source["jump"];
	    }
	}
	export class TunnelInfo {
	    id: string;
	    sessionId: string;
	    name: string;
	    type: string;
	    kind: string;
	    bind: string;
	    localPort: number;
	    remoteHost: string;
	    remotePort: number;
	    remote: string;
	    running: boolean;
	    autoStart: boolean;
	    orphaned: boolean;
	    profileAddr: string;
	
	    static createFrom(source: any = {}) {
	        return new TunnelInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.sessionId = source["sessionId"];
	        this.name = source["name"];
	        this.type = source["type"];
	        this.kind = source["kind"];
	        this.bind = source["bind"];
	        this.localPort = source["localPort"];
	        this.remoteHost = source["remoteHost"];
	        this.remotePort = source["remotePort"];
	        this.remote = source["remote"];
	        this.running = source["running"];
	        this.autoStart = source["autoStart"];
	        this.orphaned = source["orphaned"];
	        this.profileAddr = source["profileAddr"];
	    }
	}

}

