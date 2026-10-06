# WIP WIP WIP

This is a pet project with the goal to create a highly opinionated SFU and respective clients that can run on tiny little embedded boards like the ESP32. Along the way, I want to learn Zig and more about every single protocol used by WebRTC.

Most likely, this project will branch out into several subprojects. So, don't expect any meaningful commit messages for the time being. Who knows, maybe even some general purpose protocol implementations will come out of it. Until then, I will take every available shortcut that I want to take.

We'll see where this goes!

# What works vs. what's planned:

## SFU

- [x] ICE lite server
- [x] DTLS server
- [ ] SCTP
- [ ] SRTP
- [ ] Codecs from the perspective of a SFU, I guess
- [ ] Actually forwarding shit
- [ ] ???
- [x] Definitely no profit

## Client

Right now, I'm just using pion/dtls and a couple of hacks.
