---
title: "FortID CTF 2026: Ultimate PHP"
date: 2026-10-13 10:49:44 +0700
categories: [CTF Writeup, Web]
tags: [FortID, PHP, Type Juggling, Deserialization]
render_with_liquid: false
---

The challenge takes place during an identity platform migration. A single PHP form checks administrator access, two recovery answers, a migration code, and an exported profile before importing the account.

![The Ultimate PHP challenge description](/assets/img/fortid-ultimate-php/description.png)

The recovery answers illustrate why input types matter. PHP can parse a request parameter as an array even if the form expects a string. Two different arrays can turn into the same text during string conversion. A recovery check that compares the original values and then hashes the converted text is effectively comparing two different representations of the answers. Checking that each answer is a string first keeps the comparison and the hash consistent.

The migration code illustrates a different comparison rule. PHP's `==` can treat two strings as numbers if both look numeric. For digest strings, a strict comparison preserves the distinction between their exact contents.

Finally, the exported profile crosses a trust boundary. A migration form only needs a few fields to import a profile. Reading those fields into a new object after validating them lets the application control which classes are instantiated and which files it can read.

![The migration confirmation after the profile was imported](/assets/img/fortid-ultimate-php/flag.png)
