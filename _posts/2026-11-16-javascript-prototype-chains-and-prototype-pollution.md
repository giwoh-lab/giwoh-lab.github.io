---
title: "JavaScript Prototype Chains and Prototype Pollution"
date: 2026-11-16 20:36:42 +0700
categories: [Web Security, JavaScript]
tags: [JavaScript, Prototype Pollution]
render_with_liquid: false
---
An object in JavaScript is a collection of properties. Each property has a key and a value; the value can also be a function.

A **prototype** is an object from which another object can inherit properties.

## Prototype chain

Consider a `car` object:

```js
> const car = { name: "toyota", cost: 999, color: "red" };
> car.name
'toyota'
> car.cost
999
> car.color
'red'
```

In the Node.js REPL, typing `car.` and pressing Tab twice shows available properties. The exact list may differ by Node.js version:

```js
car.__proto__
car.constructor
car.hasOwnProperty
car.isPrototypeOf
car.propertyIsEnumerable
car.toLocaleString
car.toString
car.valueOf
car.color
car.cost
car.name
```

Some of these properties were not declared on `car`. Try accessing one of them:

```js
> car.toString()
'[object Object]'
```

When a property is accessed, JavaScript first looks for it on the object itself. If it is not there, JavaScript looks on the object's prototype, then on that prototype's prototype, until it finds the property or reaches `null`. This sequence is called the **prototype chain**.

```js
> Object.getPrototypeOf(car) === Object.prototype
true

> Object.getPrototypeOf(Object.prototype)
null
```

For this `car` object, the chain is:

```js
car → Object.prototype → null
```

A string literal is a primitive and has no properties of its own. When you access a property on it, JavaScript applies `ToObject` and creates a **temporary wrapper object**, then resolves the property against `String.prototype`. `Object.getPrototypeOf` performs the same coercion, which is why this returns `true`:

```js
> Object.getPrototypeOf("") === String.prototype
true
```

The primitive itself is unchanged; the wrapper is discarded immediately afterwards.

Node.js may display `Object.prototype` as `[Object: null prototype] {}`. This means that **the prototype of `Object.prototype` is `null`**:

```js
> Object.getPrototypeOf({})
[Object: null prototype] {}

> Object.getPrototypeOf(Object.getPrototypeOf({}))
null
```

Every prototype chain eventually ends at `null`. However, not every chain passes through `Object.prototype`; an object created with `Object.create(null)` is one exception.

### Why that output shows `{}`

`Object.prototype` has dozens of properties — `toString`, `hasOwnProperty`, `valueOf` — yet Node prints `{}`. The reason is that all of them are **non-enumerable**:

```js
> Object.getOwnPropertyDescriptor(Object.prototype, "toString").enumerable
false
```

Keep this in mind. It is the single most important detail for understanding why prototype pollution is damaging, and we return to it below.

## What `__proto__` actually is

`__proto__` is not a normal data property. It is an **accessor property** — a getter/setter pair — defined on `Object.prototype` itself:

```js
> Object.getOwnPropertyDescriptor(Object.prototype, "__proto__")
{
  get: [Function: get __proto__],
  set: [Function: set __proto__],
  enumerable: false,
  configurable: true
}
```

Two consequences follow, and both matter later:

1. Writing `obj.__proto__ = x` does not create a property on `obj`. It **invokes a setter** that changes `obj`'s prototype. Reading `obj.__proto__` invokes the getter.
2. An object whose chain does not include `Object.prototype` never sees that setter. For such an object, `obj["__proto__"] = x` is an ordinary assignment that creates an ordinary own property.

`__proto__` is standardised only in Annex B of the specification — the compatibility appendix for legacy web behaviour. The modern equivalents are `Object.getPrototypeOf` and `Object.setPrototypeOf`. It remains the primary attack vector precisely *because* it is legacy: it is reachable as a plain string key, so any code that does `obj[userControlledKey] = value` can trigger it.

## Prototype pollution

**Prototype pollution** is a vulnerability that lets an attacker add or change properties on a prototype object, often `Object.prototype`. Other objects may then inherit those properties through their prototype chains. "May" matters because not every object's chain includes the polluted prototype.

### Source and sink

A prototype pollution bug always has two halves, and conflating them is the most common source of confusion.

The **source** is attacker-controlled input: a URL parameter, a JSON body, a config file. The **sink** is the code that writes that input to a property path without filtering the key — typically a recursive merge, a deep clone, or a "set value at path" helper.

Input alone is never enough. This is worth demonstrating, because `{"__proto__": ...}` payloads are often described as if the payload itself does the damage.

**An object literal does not pollute.** In a literal, `__proto__:` is special syntax (specification §B.3.1) that sets the prototype of the new object:

```js
> const lit = { "__proto__": { foo: "bar" } };
> Object.hasOwn(lit, "__proto__")
false
> Object.getPrototypeOf(lit)
{ foo: 'bar' }
> ({}).foo
undefined
```

**`JSON.parse` does not pollute either.** It deliberately creates a normal own property and never invokes the setter:

```js
> const parsed = JSON.parse('{"__proto__":{"foo":"bar"}}');
> Object.hasOwn(parsed, "__proto__")
true
> ({}).foo
undefined
```

So a request body containing `__proto__` is, by itself, inert. The vulnerability appears only when application code later **copies** that own property into another object with a computed key:

```js
target[key] = source[key];   // key === "__proto__" → setter fires → prototype changed
```

That line is the sink. Everything below is a variation on it.

### Why inherited properties are dangerous

Recall that the built-in properties of `Object.prototype` are non-enumerable. A polluted property is created by ordinary assignment, so it is **enumerable**:

```js
> Object.prototype.foo = "bar";
> Object.getOwnPropertyDescriptor(Object.prototype, "foo").enumerable
true
```

This changes the behaviour of code that never mentions prototypes at all:

```js
> const o = { a: 1 };
> const seen = []; for (const k in o) seen.push(k);
> seen
[ 'a', 'foo' ]                 // for...in walks the chain and sees enumerable inherited keys

> Object.keys(o)
[ 'a' ]                        // own properties only — unaffected

> JSON.stringify(o)
'{"a":1}'                      // own properties only — unaffected
```

A single polluted key therefore leaks into every `for...in` loop in the process: validation loops, serialisers, template engines, ORM field mappers. Combined with the fact that a missing property now silently returns a value instead of `undefined`, this gives an attacker a broad and mostly invisible influence over control flow.

## Client-side prototype pollution

The following code runs in the browser and parses a query parameter as a property path:

```js
const config = {};
const params = new URLSearchParams(location.search);

for (const [key, value] of params) {
  // "__proto__[foo]" → ["__proto__", "foo"]
  const parts = key.replaceAll("]", "").split("[");

  let target = config;
  for (const part of parts.slice(0, -1)) {
    target = target[part];
  }

  target[parts.at(-1)] = value;
}

console.log(({}).foo);
```

Example request:

```
GET /?__proto__[foo]=bar
```

The vulnerable code effectively performs:

```js
const target = config["__proto__"]; // the getter returns Object.prototype
target["foo"] = "bar";              // written onto Object.prototype
```

You can inspect the result in the browser console:

```js
> config.__proto__
Object { foo: "bar" }

> Object.prototype.foo
"bar"

> ({}).foo
"bar"
```

Note what the loop does: it **follows** `config.__proto__` up to `Object.prototype` and writes there. It does not create an own property on `config`.

Client-side pollution matters mainly as a route to DOM XSS. Many libraries read optional configuration from an object without checking ownership — a sanitiser's allowlist, a router's redirect target, a template's compiler options. Polluting such a key turns an otherwise harmless parameter into script execution.

## Server-side prototype pollution

The same bug class on the server has a property the client-side version does not: `Object.prototype` belongs to the Node.js process, so **pollution persists across requests** and affects every other user until the process restarts.

### Attack example

The following Express application contains an unsafe property write:

```js
const express = require("express");
const app = express();

const config = {};
const user = { name: "alice" };

function checkAdmin(user) {
  return user.isAdmin
    ? "User is an admin"
    : "User is not an admin";
}

app.get("/set", (req, res) => {
  const url = new URL(req.originalUrl, "http://localhost");

  for (const [key, value] of url.searchParams) {
    const parts = key.replaceAll("]", "").split("[");
    let target = config;

    for (const part of parts.slice(0, -1)) {
      target = target[part];
    }

    target[parts.at(-1)] = value;
  }

  res.send("saved");
});

app.get("/check", (req, res) => {
  res.send(checkAdmin(user));
});

app.listen(3000);
```

An attacker sends a payload that adds an `isAdmin` property to `Object.prototype`:

```
GET /check
→ User is not an admin

GET /set?__proto__[isAdmin]=true
→ saved

GET /check
→ User is an admin
```

The payload causes the vulnerable code to assign the string `"true"` to `Object.prototype.isAdmin`. The `user` object does not have its own `isAdmin` property, so `checkAdmin()` finds the inherited value. Because the string `"true"` is truthy, the function incorrectly treats the user as an admin.

## References

- [MDN: Object prototypes](https://developer.mozilla.org/en-US/docs/Learn_web_development/Extensions/Advanced_JavaScript_objects/Object_prototypes)
- [PortSwigger: JavaScript prototypes and inheritance](https://portswigger.net/web-security/prototype-pollution/javascript-prototypes-and-inheritance)
- [PortSwigger: Prototype Pollution](https://portswigger.net/web-security/prototype-pollution)
- [PortSwigger: Server-side prototype pollution](https://portswigger.net/web-security/prototype-pollution/server-side)