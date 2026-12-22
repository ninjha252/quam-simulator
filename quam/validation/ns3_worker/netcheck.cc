/*
 * netcheck.cc : ns-3 side of the QuAM network cross-check (validation only).
 *
 * Reads a schedule file written by quam_side.schedule_text (topology, static routes, every message
 * QuAM emitted), replays it over point-to-point links with UDP, and prints ONE JSON object:
 * per-message tx/rx records and per-flow FlowMonitor totals. It contains no QuAM logic and no
 * tuning knobs: link delay, rate and loss come from the schedule, which comes from QuAM's topology.
 *
 * Schedule lines:
 *   seed N | queue fifo|prio | buffer_packets N | nodes N
 *   link a b rate_bps delay_ms loss
 *   route n0 n1 ... nk                    (static route for the pair n0 -> nk)
 *   msg id t_s src dst bytes cls pace_s   (cls 1 = C37.118, 2 = MMS, 3 = flood)
 * A message larger than one MTU payload is sent as several UDP datagrams; pace_s spreads them
 * evenly over pace_s seconds (0 = back to back at t_s). A message is delivered when all of its
 * datagrams arrive.
 *
 * Written against long-stable ns-3 APIs; the exact release is recorded by the build script.
 */
#include "ns3/core-module.h"
#include "ns3/flow-monitor-module.h"
#include "ns3/internet-module.h"
#include "ns3/network-module.h"
#include "ns3/point-to-point-module.h"
#include "ns3/traffic-control-module.h"

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

using namespace ns3;

namespace
{
const uint32_t kMaxPayload = 1472; // 1500 B MTU - 20 B IPv4 - 8 B UDP
const uint32_t kHdr = 8;           // id (4) + fragment (2) + fragment count (2)
const uint16_t kBasePort = 9000;

struct MsgDef
{
    uint32_t id;
    double t;
    uint32_t src;
    uint32_t dst;
    uint32_t bytes;
    int cls;
    double pace;
};

struct MsgRec
{
    double tx = -1.0;
    double rxLast = -1.0;
    uint32_t nfrag = 0;
    uint32_t nrecv = 0;
};

std::map<uint32_t, MsgRec> g_rec;
std::vector<std::vector<Ptr<Socket>>> g_src; // [node][cls]
std::vector<Ipv4Address> g_dstAddr;           // per node, address used as destination

void
OnRecv(Ptr<Socket> s)
{
    Ptr<Packet> p;
    while ((p = s->Recv()))
    {
        uint8_t hdr[kHdr];
        p->CopyData(hdr, kHdr);
        uint32_t id = (uint32_t(hdr[0]) << 24) | (uint32_t(hdr[1]) << 16) |
                      (uint32_t(hdr[2]) << 8) | uint32_t(hdr[3]);
        MsgRec& r = g_rec[id];
        r.nrecv++;
        r.rxLast = Simulator::Now().GetSeconds();
    }
}

void
SendFrag(const MsgDef m, uint32_t j, uint32_t nfrag)
{
    uint32_t payload = (j + 1 < nfrag) ? kMaxPayload : (m.bytes - kMaxPayload * (nfrag - 1));
    if (payload < kHdr)
    {
        payload = kHdr;
    }
    std::vector<uint8_t> buf(payload, 0);
    buf[0] = (m.id >> 24) & 0xff;
    buf[1] = (m.id >> 16) & 0xff;
    buf[2] = (m.id >> 8) & 0xff;
    buf[3] = m.id & 0xff;
    buf[4] = (j >> 8) & 0xff;
    buf[5] = j & 0xff;
    buf[6] = (nfrag >> 8) & 0xff;
    buf[7] = nfrag & 0xff;
    Ptr<Packet> p = Create<Packet>(buf.data(), payload);
    if (j == 0)
    {
        g_rec[m.id].tx = Simulator::Now().GetSeconds();
    }
    g_src[m.src][m.cls]->SendTo(p, 0, InetSocketAddress(g_dstAddr[m.dst], kBasePort + m.cls));
}
} // namespace

int
main(int argc, char* argv[])
{
    std::string schedPath;
    CommandLine cmd(__FILE__);
    cmd.AddValue("schedule", "schedule file", schedPath);
    cmd.Parse(argc, argv);
    if (schedPath.empty())
    {
        std::fprintf(stderr, "usage: netcheck --schedule=FILE\n");
        return 2;
    }

    struct LinkDef
    {
        uint32_t a, b;
        double rate, delayMs, loss;
    };
    std::vector<LinkDef> links;
    std::vector<std::vector<uint32_t>> routes;
    std::vector<MsgDef> msgs;
    uint32_t seed = 1;
    uint32_t nNodes = 0;
    uint32_t bufPkts = 100;
    std::string queue = "fifo";

    std::ifstream in(schedPath);
    std::string line;
    while (std::getline(in, line))
    {
        std::istringstream ss(line);
        std::string tag;
        ss >> tag;
        if (tag == "seed")
        {
            ss >> seed;
        }
        else if (tag == "queue")
        {
            ss >> queue;
        }
        else if (tag == "buffer_packets")
        {
            ss >> bufPkts;
        }
        else if (tag == "nodes")
        {
            ss >> nNodes;
        }
        else if (tag == "link")
        {
            LinkDef l;
            ss >> l.a >> l.b >> l.rate >> l.delayMs >> l.loss;
            links.push_back(l);
        }
        else if (tag == "route")
        {
            std::vector<uint32_t> r;
            uint32_t n;
            while (ss >> n)
            {
                r.push_back(n);
            }
            routes.push_back(r);
        }
        else if (tag == "msg")
        {
            MsgDef m;
            ss >> m.id >> m.t >> m.src >> m.dst >> m.bytes >> m.cls >> m.pace;
            msgs.push_back(m);
        }
    }

    RngSeedManager::SetSeed(1);
    RngSeedManager::SetRun(seed);

    NodeContainer nodes;
    nodes.Create(nNodes);
    InternetStackHelper stack;
    Ipv4StaticRoutingHelper staticRh;
    stack.SetRoutingHelper(staticRh);
    stack.Install(nodes);

    // Buffers. The device queue is 1 packet so that the queue disc holds the backlog; the queue
    // disc size is the buffer under test (QuAM's interim backend cites ns-3's default of 100
    // packets x 1500 B).
    std::string bufStr = std::to_string(bufPkts) + "p";
    std::map<std::pair<uint32_t, uint32_t>, std::pair<uint32_t, Ipv4Address>> nbr; // (a,b)->(if on a, addr of b)
    std::vector<std::vector<Ipv4Address>> nodeAddrs(nNodes);
    int stream = 100;
    for (uint32_t k = 0; k < links.size(); ++k)
    {
        PointToPointHelper p2p;
        p2p.SetDeviceAttribute("DataRate", DataRateValue(DataRate(links[k].rate)));
        p2p.SetChannelAttribute("Delay", TimeValue(Seconds(links[k].delayMs / 1000.0)));
        p2p.SetQueue("ns3::DropTailQueue<Packet>", "MaxSize", StringValue("1p"));
        NetDeviceContainer devs = p2p.Install(nodes.Get(links[k].a), nodes.Get(links[k].b));

        for (uint32_t d = 0; d < 2; ++d)
        {
            Ptr<RateErrorModel> em = CreateObject<RateErrorModel>();
            em->SetAttribute("ErrorUnit", EnumValue(RateErrorModel::ERROR_UNIT_PACKET));
            em->SetAttribute("ErrorRate", DoubleValue(links[k].loss));
            em->AssignStreams(stream++);
            devs.Get(d)->SetAttribute("ReceiveErrorModel", PointerValue(em));
        }

        TrafficControlHelper tch;
        if (queue == "prio")
        {
            uint16_t handle = tch.SetRootQueueDisc("ns3::PrioQueueDisc",
                                                   "Priomap",
                                                   StringValue("2 2 2 2 1 2 0 2 2 2 2 2 2 2 2 2"));
            TrafficControlHelper::ClassIdList cid =
                tch.AddQueueDiscClasses(handle, 3, "ns3::QueueDiscClass");
            for (int c = 0; c < 3; ++c)
            {
                tch.AddChildQueueDisc(handle,
                                      cid[c],
                                      "ns3::FifoQueueDisc",
                                      "MaxSize",
                                      StringValue(bufStr));
            }
        }
        else
        {
            tch.SetRootQueueDisc("ns3::FifoQueueDisc", "MaxSize", StringValue(bufStr));
        }
        tch.Install(devs);

        Ipv4AddressHelper ah;
        std::ostringstream base;
        base << "10.1." << (k + 1) << ".0";
        ah.SetBase(Ipv4Address(base.str().c_str()), "255.255.255.0");
        Ipv4InterfaceContainer ifc = ah.Assign(devs);
        nbr[{links[k].a, links[k].b}] = {ifc.Get(0).second, ifc.GetAddress(1)};
        nbr[{links[k].b, links[k].a}] = {ifc.Get(1).second, ifc.GetAddress(0)};
        nodeAddrs[links[k].a].push_back(ifc.GetAddress(0));
        nodeAddrs[links[k].b].push_back(ifc.GetAddress(1));
    }

    g_dstAddr.resize(nNodes);
    for (uint32_t n = 0; n < nNodes; ++n)
    {
        g_dstAddr[n] = nodeAddrs[n].empty() ? Ipv4Address("127.0.0.1") : nodeAddrs[n][0];
    }

    // Static routes taken from QuAM's computed paths (QuAM routes by latency, not hop count).
    std::set<std::pair<uint32_t, uint32_t>> haveRoute;
    for (const auto& r : routes)
    {
        uint32_t dst = r.back();
        for (size_t i = 0; i + 1 < r.size(); ++i)
        {
            if (!haveRoute.insert({r[i], dst}).second)
            {
                continue;
            }
            Ptr<Ipv4> ip = nodes.Get(r[i])->GetObject<Ipv4>();
            Ptr<Ipv4StaticRouting> sr = staticRh.GetStaticRouting(ip);
            auto it = nbr.find({r[i], r[i + 1]});
            sr->AddHostRouteTo(g_dstAddr[dst], it->second.second, it->second.first);
        }
    }

    // Sinks and source sockets (one of each per node and class).
    g_src.assign(nNodes, std::vector<Ptr<Socket>>(4));
    const uint8_t sockPrio[4] = {0, 4, 2, 6}; // cls 1 -> band 1, cls 2 -> band 2, cls 3 -> band 0
    for (uint32_t n = 0; n < nNodes; ++n)
    {
        for (int c = 1; c <= 3; ++c)
        {
            Ptr<Socket> sink = Socket::CreateSocket(nodes.Get(n), UdpSocketFactory::GetTypeId());
            sink->Bind(InetSocketAddress(Ipv4Address::GetAny(), kBasePort + c));
            sink->SetRecvCallback(MakeCallback(&OnRecv));
            Ptr<Socket> src = Socket::CreateSocket(nodes.Get(n), UdpSocketFactory::GetTypeId());
            src->SetPriority(sockPrio[c]);
            g_src[n][c] = src;
        }
    }

    double lastT = 0.0;
    for (const auto& m : msgs)
    {
        uint32_t nfrag = (m.bytes + kMaxPayload - 1) / kMaxPayload;
        if (nfrag == 0)
        {
            nfrag = 1;
        }
        g_rec[m.id].nfrag = nfrag;
        for (uint32_t j = 0; j < nfrag; ++j)
        {
            double tj = m.t + (m.pace > 0.0 ? m.pace * double(j) / double(nfrag) : 0.0);
            lastT = std::max(lastT, tj);
            Simulator::Schedule(Seconds(tj), &SendFrag, m, j, nfrag);
        }
    }

    FlowMonitorHelper fmh;
    Ptr<FlowMonitor> mon = fmh.InstallAll();
    Simulator::Stop(Seconds(lastT + 30.0));
    Simulator::Run();
    mon->CheckForLostPackets();

    std::printf("{\"seed\":%u,\"queue\":\"%s\",\"buffer_packets\":%u,\"n_msgs\":%zu,\"messages\":[",
                seed,
                queue.c_str(),
                bufPkts,
                msgs.size());
    bool first = true;
    for (const auto& kv : g_rec)
    {
        std::printf("%s[%u,%.9f,%.9f,%u,%u]",
                    first ? "" : ",",
                    kv.first,
                    kv.second.tx,
                    kv.second.rxLast,
                    kv.second.nfrag,
                    kv.second.nrecv);
        first = false;
    }
    std::printf("],\"flows\":[");
    Ptr<Ipv4FlowClassifier> cls = DynamicCast<Ipv4FlowClassifier>(fmh.GetClassifier());
    first = true;
    for (const auto& kv : mon->GetFlowStats())
    {
        Ipv4FlowClassifier::FiveTuple t = cls->FindFlow(kv.first);
        std::ostringstream sa;
        std::ostringstream da;
        t.sourceAddress.Print(sa);
        t.destinationAddress.Print(da);
        const FlowMonitor::FlowStats& s = kv.second;
        std::printf("%s{\"src\":\"%s\",\"dst\":\"%s\",\"dport\":%u,\"tx_packets\":%u,"
                    "\"rx_packets\":%u,\"lost_packets\":%u,\"delay_sum_s\":%.9f,"
                    "\"jitter_sum_s\":%.9f}",
                    first ? "" : ",",
                    sa.str().c_str(),
                    da.str().c_str(),
                    t.destinationPort,
                    s.txPackets,
                    s.rxPackets,
                    s.lostPackets,
                    s.delaySum.GetSeconds(),
                    s.jitterSum.GetSeconds());
        first = false;
    }
    std::printf("]}\n");
    Simulator::Destroy();
    return 0;
}
