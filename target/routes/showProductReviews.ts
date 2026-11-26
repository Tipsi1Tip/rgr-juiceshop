/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'

import * as security from '../lib/insecurity'
import { type Review } from '@juice-shop/data/types'
import * as db from '../data/mongodb'
import * as utils from '../lib/utils'
import { toIntegerId } from '../lib/rgrValidation'

export function showProductReviews () {
  return (req: Request, res: Response, next: NextFunction) => {
    // RGR-FIX V6 (CWE-943/CWE-400): coerce the product id to an integer and query a
    // plain field instead of a server-side-JavaScript $where expression. Payloads
    // such as "sleep(2000)" are no longer evaluated, preventing the NoSQL DoS.
    const id = toIntegerId(req.params.id)
    if (id === null) {
      res.status(400).json({ error: 'Wrong Param' })
      return
    }

    db.reviewsCollection.find({ product: id }).then((reviews: Review[]) => {
      const user = security.authenticatedUsers.from(req)
      for (let i = 0; i < reviews.length; i++) {
        if (user === undefined || reviews[i].likedBy.includes(user.data.email)) {
          reviews[i].liked = true
        }
      }
      res.json(utils.queryResultToJson(reviews))
    }, () => {
      res.status(400).json({ error: 'Wrong Params' })
    })
  }
}
