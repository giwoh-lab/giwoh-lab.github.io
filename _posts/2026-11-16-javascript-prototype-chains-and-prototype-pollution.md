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

## Checking property ownership

The `car` example distinguishes two questions that look similar in code. `car.toString` asks whether a value can be found anywhere on the chain. `Object.hasOwn(car, "toString")` asks whether that key belongs to `car` itself.

```js
> Object.hasOwn(car, "name")
true
> Object.hasOwn(car, "toString")
false
```

That distinction matters when an application reads options from an object. Check ownership before accepting an option, and validate its type before using its value. For a dictionary of user-supplied keys, a `Map` keeps entries separate from object properties.
