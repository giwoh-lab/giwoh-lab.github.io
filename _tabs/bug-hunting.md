---
title: Bug Hunting
icon: fas fa-bug
order: 0
permalink: /bug-hunting/
description: Hoang Tran Duy Huy's bug bounty profiles and web security writing.
---

I'm Hoang Tran Duy Huy, an Information Security student at UIT. I use the handle **vivixect0r** for bug hunting.

- [HackerOne · vivixect0r](https://hackerone.com/vivixect0r?type=user)
- [Intigriti · vivixect0r](https://app.intigriti.com/researcher/profile/vivixect0r)

{% assign research_posts = site.categories['Bug Hunting'] %}
{% if research_posts and research_posts.size > 0 %}
## Research writeups

{% for post in research_posts %}
- [{{ post.title | escape }}]({{ post.url | relative_url }}) · {{ post.date | date: "%b %Y" }}
{% endfor %}
{% endif %}

## CTF writeups

I also write about web security challenges. My [CTF writeups]({{ '/categories/ctf-writeup/' | relative_url }}) walk through the source code and the observations that led me to each finding.
