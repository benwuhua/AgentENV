mod codec {
    #![allow(dead_code)]
    include!("bench.rs");
    pub fn strata() {
        let data=std::fs::read(std::env::args().nth(1).unwrap()).unwrap();
        let mut by:BTreeMap<(usize,u16,u16),[u64;13]>=BTreeMap::new();
        let mut ws=Scratch{plain:[0;4608],alt:[0;3*N],xor:[0;N]};let mut packed=[0;N];
        for r in data.chunks_exact(SZ) {
            let s=u16::from_le_bytes(r[8..10].try_into().unwrap());let t=u16::from_le_bytes(r[10..12].try_into().unwrap());
            let a:&Page=r[24..24+N].try_into().unwrap();let b:&Page=r[24+N..].try_into().unwrap();let kind=r[16];
            let diff=if kind==2 {a.iter().zip(b).filter(|(l,h)|l!=h).count()}else{N+1};
            for mode in [1usize,5] {
                let e=encode(mode,a,b,kind,&mut ws,&mut packed);
                let c=by.entry((mode,s,t)).or_default();c[0]+=1;c[1]+=e.baseline as u64;c[2]+=e.n as u64;c[3]+=u64::from(e.baseline==N);
                c[4]+=u64::from(e.baseline==N && e.n<N);c[5]+=u64::from(e.baseline==N && kind==2);c[6]+=u64::from(e.baseline>0 && kind==2);
                if kind==2 && e.baseline>0 { c[7]+=e.baseline as u64;c[8]+=u64::from(diff==0);c[9]+=u64::from((1..=64).contains(&diff));c[10]+=u64::from((1..=256).contains(&diff)); }
                c[11]+=u64::from(kind==0);c[12]+=u64::from(kind==1);
            }
        }
        println!("codec,slot,step,rows,plain_bytes,xor_bytes,plain_raw,rescued_raw,raw_nonzero_base,nonzero_pair_rows,eligible_bytes,identical,changed_1_64,changed_1_256,hole_pages,mapped_zero_pages");
        for ((mode,s,t),c) in by {print!("{},{},{}",NAME[mode],s,t);for v in c {print!(",{}",v);}println!();}
    }
}
fn main(){codec::strata();}
