use lz4_flex::block;
use std::collections::BTreeMap;
use std::convert::TryInto;
use std::hint::black_box;
use std::time::Instant;

const N:usize=4096;
const MAX:usize=3840;
const SZ:usize=24+2*N;
const ZERO:u8=0;
const RAW:u8=1;
const LZ:u8=2;
const XOR:u8=3;
const RLE:u8=4;
const DICT:u8=5;
const NAME:[&str;6]=["flex_plain","flex_xor","flex_xbzrle","flex_dict","native_plain","native_xor"];
extern "C" {
    fn LZ4_compress_default(src:*const u8,dst:*mut u8,src_size:i32,cap:i32)->i32;
    fn LZ4_decompress_safe(src:*const u8,dst:*mut u8,compressed_size:i32,cap:i32)->i32;
    fn LZ4_versionNumber()->i32;
}
type Page=[u8;N];
struct Scratch {plain:[u8;4608], alt:[u8;3*N], xor:Page}
fn uxor(a:&Page,b:&Page,out:&mut Page) {
    for ((left,right),res) in a.chunks_exact(8).zip(b.chunks_exact(8)).zip(out.chunks_exact_mut(8)) {
        let x=u64::from_ne_bytes(left.try_into().unwrap())^u64::from_ne_bytes(right.try_into().unwrap());
        res.copy_from_slice(&x.to_ne_bytes());
    }
}
fn lz(native:bool,buf:&Page,out:&mut[u8])->usize {
    if native {
        let n=unsafe{LZ4_compress_default(buf.as_ptr(),out.as_mut_ptr(),N as i32,MAX as i32)};
        if n==0 {N} else {n as usize}
    } else {
        let n=block::compress_into(buf,out).unwrap();
        if n<=MAX {n} else {N}
    }
}
fn put_run(mut v:usize,out:&mut[u8],i:&mut usize) {
    while v>=128 {out[*i]=128|((v&127)as u8);*i+=1;v>>=7;}
    out[*i]=v as u8;*i+=1;
}
fn get_run(data:&[u8],i:&mut usize)->usize {
    let mut v=0;let mut shift=0;
    loop {let b=data[*i];*i+=1;v|=((b&127)as usize)<<shift;if b<128{return v;}shift+=7;assert!(shift<=14);}
}
// XBZRLE transmits the new byte literals after the unchanged run, matching QEMU's grammar.
fn xbzrle(a:&Page,b:&Page,out:&mut[u8],limit:usize)->usize {
    let mut at=0;let mut written=0;
    while at<N {
        let start=at;while at<N && a[at]==b[at] {at+=1;}
        if at==N {break;}
        put_run(at-start,out,&mut written);
        let from=at;while at<N && a[at]!=b[at] {at+=1;}
        put_run(at-from,out,&mut written);
        if written+at-from>=limit {return N;}
        out[written..written+at-from].copy_from_slice(&a[from..at]);written+=at-from;
    }
    written
}
#[derive(Copy,Clone)]
struct Enc {flag:u8,n:usize,baseline:usize}
#[inline(never)]
fn encode(mode:usize,a:&Page,b:&Page,base_kind:u8,ws:&mut Scratch,dst:&mut Page)->Enc {
    if !a.iter().any(|&x|x!=0) {return Enc{flag:ZERO,n:0,baseline:0};}
    let native=mode>=4;
    let baseline=lz(native,a,&mut ws.plain);
    let mut n=baseline;let mut flag=if n==N {RAW} else {LZ};
    if mode!=0 && mode!=4 && base_kind!=0 && b.iter().any(|&x|x!=0) {
        let (k,f)=match mode {
            1|5=>{uxor(a,b,&mut ws.xor);(lz(native,&ws.xor,&mut ws.alt),XOR)},
            2=>(xbzrle(a,b,&mut ws.alt,n),RLE),
            3=>{let k=block::compress_into_with_dict(a,&mut ws.alt,b).unwrap();(if k<=MAX {k} else {N},DICT)},
            _=>unreachable!()
        };
        if k<n && k<=MAX {n=k;flag=f;}
    }
    match flag {RAW=>dst.copy_from_slice(a),LZ=>dst[..n].copy_from_slice(&ws.plain[..n]),_=>dst[..n].copy_from_slice(&ws.alt[..n])};
    Enc{flag,n,baseline}
}
#[inline(never)]
fn decode(mode:usize,e:Enc,payload:&Page,b:&Page,res:&mut Page,tmp:&mut Page) {
    let src=&payload[..e.n];
    match e.flag {
        ZERO=>res.fill(0),RAW=>res.copy_from_slice(src),
        LZ|XOR=>{
            let buf=if e.flag==LZ {&mut *res} else {&mut *tmp};
            if mode>=4 {
                let k=unsafe{LZ4_decompress_safe(src.as_ptr(),buf.as_mut_ptr(),src.len() as i32,N as i32)};
                assert_eq!(k,N as i32);
            } else {assert_eq!(block::decompress_into(src,buf).unwrap(),N);}
            if e.flag==XOR {uxor(tmp,b,res);}
        }
        RLE=>{res.copy_from_slice(b);let mut at=0;let mut i=0;
            while i<src.len() {at+=get_run(src,&mut i);let n=get_run(src,&mut i);
                res[at..at+n].copy_from_slice(&src[i..i+n]); at+=n;i+=n;}
        }
        DICT=>{assert_eq!(block::decompress_into_with_dict(src,res,b).unwrap(),N);}
        _=>panic!("flag"),
    }
}
#[derive(Default,Clone)]
struct Tot {rows:u64,bytes:u64,plain:u64,eligible_bytes:u64,raw:u64,rescue:u64,flags:[u64;6],kind:[u64;3],equal:u64,small64:u64,small256:u64,dirtyzero:u64}
fn add(t:&mut Tot,e:Enc,kind:u8,diff:usize) {
    t.rows+=1;t.bytes+=e.n as u64;t.plain+=e.baseline as u64;
    t.flags[e.flag as usize]+=1;t.kind[kind as usize]+=1;
    if e.baseline==N {t.raw+=1;if e.n<N {t.rescue+=1;}}
    if kind==2 && e.baseline>0 {t.eligible_bytes+=e.baseline as u64;t.equal+=u64::from(diff==0);
        t.small64+=u64::from(diff<=64);t.small256+=u64::from(diff<=256);}
    if e.flag==ZERO {t.dirtyzero+=1;}
}
fn stats(v:&mut[u64])->(f64,f64) {
    v.sort_unstable();(v.iter().sum::<u64>()as f64/(v.len() as f64*1000.),v[(v.len()*95).div_ceil(100)-1]as f64/1000.)
}
fn main() {
    let args:Vec<_>=std::env::args().collect();
    assert_eq!(unsafe{LZ4_versionNumber()},11000);
    let corpus=std::fs::read(&args[1]).unwrap();
    assert_eq!(corpus.len()%SZ,0);let n=corpus.len()/SZ;
    let mut ws=Scratch{plain:[0;4608],alt:[0;3*N],xor:[0;N]};
    let mut packed=[0;N];let mut decoded=[0;N];let mut temp=[0;N];
    let mut diff=Vec::with_capacity(n);let mut kindcounts=[0;3];
    let mut offset=std::collections::HashSet::new();
    for r in corpus.chunks_exact(SZ) {
        let a=&r[24..24+N];let b=&r[24+N..];assert!(r[16]<3);assert_eq!(r[16]==2,b.iter().any(|&x|x!=0));
        assert!(offset.insert(&r[8..16]));kindcounts[r[16]as usize]+=1;
        diff.push(if r[16]==2 {a.iter().zip(b).filter(|(l,h)|l!=h).count()}else{N+1});
    }
    println!("ENV\t{}\t{}\t{}\t{}",n,kindcounts[0],kindcounts[1],kindcounts[2]);
    let mut encode_t:Vec<Vec<u64>>=(0..6).map(|_|Vec::with_capacity(n*3)).collect();
    let mut decode_t=encode_t.clone();let mut totals=vec![Tot::default();6];
    let mut groups:BTreeMap<(usize,u16),Tot>=BTreeMap::new();
    for round in 0..3 {
        let order=match round {0=>[0,1,2,3,4,5],1=>[5,4,3,2,1,0],_=>[3,5,1,4,0,2]};
        for mode in order {
            for row in corpus.chunks_exact(SZ).take(512) {
                let a=row[24..24+N].try_into().unwrap();let b=row[24+N..].try_into().unwrap();
                let e=encode(mode,a,b,row[16],&mut ws,&mut packed);decode(mode,e,&packed,b,&mut decoded,&mut temp);assert_eq!(&decoded,a);
            }
            let mut sum=0u64;
            for (i,r) in corpus.chunks_exact(SZ).enumerate() {
                let a:&Page=r[24..24+N].try_into().unwrap();let b:&Page=r[24+N..].try_into().unwrap();
                let t=Instant::now();let e=encode(mode,black_box(a),b,r[16],&mut ws,&mut packed);
                let enc_ns=t.elapsed().as_nanos() as u64;
                let t=Instant::now();decode(mode,e,black_box(&packed),b,&mut decoded,&mut temp);
                let dec_ns=t.elapsed().as_nanos() as u64;assert_eq!(black_box(&decoded),a,"mode {} row {}",mode,i);
                encode_t[mode].push(enc_ns);decode_t[mode].push(dec_ns);sum+=e.n as u64;
                if round==0 {
                    add(&mut totals[mode],e,r[16],diff[i]);let slot=u16::from_le_bytes(r[8..10].try_into().unwrap());
                    add(groups.entry((mode,slot)).or_default(),e,r[16],diff[i]);
                }
            }
            assert_eq!(sum,totals[mode].bytes);
        }
    }
    for (mode,t) in totals.iter().enumerate() {
        let (em,ep)=stats(&mut encode_t[mode]);let(dm,dp)=stats(&mut decode_t[mode]);
        println!("TOTAL\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{:.4}\t{:.4}\t{:.4}\t{:.4}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            NAME[mode],t.rows,t.bytes,t.plain,t.raw,t.rescue,t.eligible_bytes,em,ep,dm,dp,
            t.flags[0],t.flags[1],t.flags[2],t.flags[3],t.flags[4],t.flags[5],t.equal,t.small64,t.small256,t.kind[2],encode_t[mode].len());
    }
    for ((mode,slot),t) in &groups {
        println!("GROUP\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",NAME[*mode],slot,t.rows,t.bytes,t.plain,t.raw,t.rescue,t.eligible_bytes,t.kind[0],t.kind[1],t.kind[2]);
    }
}
